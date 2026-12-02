package pw.binom.tls.socket

import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult

/**
 * Lowest-level SSLSession backed by `javax.net.ssl.SSLEngine`. Sync, byte-array
 * based — matches the OpenSSL BIO_read/BIO_write semantics, so the same user
 * code works on JVM and native.
 */
actual class SSLSession internal constructor(
    private val engine: SSLEngine,
    /**
     * Имя, которому обязан соответствовать сертификат собеседника.
     *
     * Проверяется ЯВНО после завершения рукопожатия. Причина: JSSE с
     * `endpointIdentificationAlgorithm = "HTTPS"` пропускает сверку, когда
     * серт уже доверен как якорь в truststore (типичный случай приватного CA
     * и тестов). Без явной проверки «чужое имя» проходит молча.
     */
    private val expectedHostname: String? = null,
) : AutoCloseable {

    private var hostnameChecked = false

    actual enum class State { OK, WANT_READ, WANT_WRITE, CLOSED, ERROR }

    private val packetBufSize = engine.session.packetBufferSize.coerceAtLeast(1024)
    private val appBufSize = engine.session.applicationBufferSize.coerceAtLeast(1024)
    private val netIn = ByteBuffer.allocateDirect(packetBufSize * 2)
    private val netOut = ByteBuffer.allocateDirect(packetBufSize * 2)
    private val appIn = ByteBuffer.allocateDirect(appBufSize * 2)
    private val appOut = ByteBuffer.allocateDirect(appBufSize * 2)

    init {
        netOut.flip()
        netIn.flip()
        appIn.flip()
        appOut.flip()
    }

    actual fun readNet(dst: ByteArray, offset: Int, length: Int): Int {
        /*
         * ⚠️ ПОРЯДОК КРИТИЧЕН, здесь был дефект №1.
         *
         * `netOut` по умолчанию в режиме ЧТЕНИЯ (flip в init) — он держит
         * готовые записи для отдачи наружу. `engine.wrap` требует режима
         * ЗАПИСИ. Прежний код вызывал wrap на буфере в режиме чтения: JSSE
         * молча возвращал BUFFER_OVERFLOW (0 байт, 0 consumed, БЕЗ
         * исключения), `mapStatus` превращал это в WANT_WRITE.
         *
         * Следствие: первый ClientHello не уходил в сеть никогда. Обе
         * стороны вставали в WANT_READ, рукопожатие не начиналось — ровно
         * тот симптом, что ловили на mTLS/LDAPS.
         */
        /*
         * Инвариант `netOut`: после `readNet` он ВСЕГДА в режиме записи
         * (`compact()` в конце уже выставил limit=capacity). Поэтому здесь
         * только `limit`, без второго `compact`.
         *
         * ⚠️ Двойной `compact` поверх режима записи — ошибка, которую легко
         * не заметить: на буфере (position=0, limit=capacity) он копирует
         * capacity байт «сами в себя» и ставит position=capacity. Буфер
         * становится полон мусором, `wrap` получает remaining=0, отдаёт
         * BUFFER_OVERFLOW, а `flip` затем объявляет эти мусорные байты
         * готовыми к отправке — наружу уходят 33418 байт (ровно ёмкость).
         */
        netOut.limit(netOut.capacity())
        drainNetOut()
        netOut.flip()
        val available = netOut.remaining()
        if (available == 0) {
            netOut.compact()
            return 0
        }
        val n = minOf(available, length)
        netOut.get(dst, offset, n)
        netOut.compact()
        return n
    }

    actual fun writeNet(src: ByteArray, offset: Int, length: Int): Int {
        netIn.compact()
        netIn.limit(netIn.capacity())
        val space = netIn.remaining()
        if (space == 0) {
            netIn.flip()
            return 0
        }
        val accepted = minOf(space, length)
        netIn.put(src, offset, accepted)
        netIn.flip()
        tryUnwrap()
        return accepted
    }

    actual fun writeApp(src: ByteArray, offset: Int, length: Int): SSLStatus {
        verifyHostnameOnce()
        // If we already have unflipped data in appOut from a previous call
        // that the engine didn't consume, do NOT re-put src. The caller
        // must advance their position based on the previous bytesConsumed.
        // Re-putting would duplicate the data, and the engine would wrap
        // (and the peer would receive) the same bytes multiple times.
        val appOutEmpty = appOut.position() == 0
        if (appOutEmpty) {
            appOut.clear()
            appOut.put(src, offset, length)
        }
        appOut.flip()
        val r = engine.wrap(appOut, netOut)
        val state = mapStatus(r)
        if (r.bytesConsumed() == appOut.limit()) {
            // engine consumed all the data; reset for next call
            appOut.compact()
            appOut.limit(appOut.capacity())
        }
        return SSLStatus(state, r.bytesConsumed())
    }

    actual fun readApp(dst: ByteArray, offset: Int, length: Int): SSLStatus {
        verifyHostnameOnce()
        if (appIn.remaining() == 0) {
            appIn.compact()
            appIn.limit(appIn.capacity())
            val r = engine.unwrap(netIn, appIn)
            appIn.flip()
            if (r.bytesProduced() == 0) {
                return SSLStatus(mapStatus(r), 0)
            }
        }
        val n = minOf(appIn.remaining(), length)
        appIn.get(dst, offset, n)
        return SSLStatus(State.OK, n)
    }

    actual fun shutdown() {
        engine.closeOutbound()
        try {
            appOut.compact()
            appOut.limit(appOut.capacity())
            engine.wrap(appOut, netOut)
            appOut.flip()
        } catch (_: Throwable) {
        }
    }

    actual override fun close() {
        try {
            engine.closeOutbound()
        } catch (_: Throwable) {
        }
    }

    private fun drainNetOut() {
        if (engine.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
            appOut.compact()
            appOut.limit(appOut.capacity())
            val r = engine.wrap(appOut, netOut)
            appOut.flip()
        }
        runDelegatedTasks()
        /*
         * Рукопожатие завершается и на wrap (последний flight клиента), и на
         * unwrap. Проверять имя только в одном месте недостаточно: успешный
         * handshake без единого unwrap после FINISHED проходит мимо проверки.
         */
        verifyHostnameOnce()
    }

    private fun tryUnwrap() {
        runDelegatedTasks()
        verifyHostnameOnce()
        if (engine.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_UNWRAP ||
            engine.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_TASK ||
            netIn.hasRemaining()
        ) {
            while (netIn.hasRemaining()) {
                appIn.compact()
                appIn.limit(appIn.capacity())
                val r = engine.unwrap(netIn, appIn)
                appIn.flip()
                runDelegatedTasks()
                if (r.status == SSLEngineResult.Status.BUFFER_UNDERFLOW ||
                    r.status == SSLEngineResult.Status.CLOSED) {
                    break
                }
                if (r.bytesProduced() == 0 && r.bytesConsumed() == 0) break
            }
        }
    }

    /**
     * Сверить имя из сертификата собеседника с ожидаемым.
     *
     * Вызывается один раз, при первом переходе рукопожатия в FINISHED.
     * Использует штатный `HostnameChecker`-эквивалент JSSE через
     * `X509ExtendedTrustManager`-подобную логику: разбираем SAN/CN сами,
     * потому что `HttpsURLConnection.getDefaultHostnameVerifier()` для
     * произвольного сокета не предназначен и ведёт себя по-разному в разных JDK.
     */
    actual fun verifyPeerHostname() {
        if (hostnameChecked || expectedHostname.isNullOrEmpty()) return
        val peer = try {
            engine.session.peerCertificates.firstOrNull() as? java.security.cert.X509Certificate
        } catch (_: Throwable) {
            null
        } ?: throw TLSHandshakeException(
            "рукопожатие состоялось, но сертификат собеседника недоступен — " +
                "проверить имя '$expectedHostname' невозможно",
        )
        hostnameChecked = true
        if (!hostnameMatches(expectedHostname, peer)) {
            throw TLSHandshakeException(
                "сертификат выписан не на '$expectedHostname' — проверка имени не пройдена",
            )
        }
    }

    private fun verifyHostnameOnce() {
        if (hostnameChecked || expectedHostname.isNullOrEmpty()) return
        /*
         * ⚠️ Признак готовности — НАЛИЧИЕ сертификата собеседника, а не
         * `handshakeStatus`.
         *
         * Привязка к `FINISHED`/`NOT_HANDSHAKING` давала флак: в TLS 1.3 статус
         * успевает смениться между вызовами, и проверка то срабатывала, то
         * проскакивала мимо. Сертификат же появляется сразу после
         * Certificate-сообщения и дальше не меняется — это устойчивый признак.
         */
        val peer = try {
            engine.session.peerCertificates.firstOrNull() as? java.security.cert.X509Certificate
        } catch (_: Throwable) {
            null
        } ?: return
        hostnameChecked = true
        if (!hostnameMatches(expectedHostname, peer)) {
            throw TLSHandshakeException(
                "сертификат выписан не на '$expectedHostname' — проверка имени не пройдена",
            )
        }
    }

    /** RFC 6125: SAN dNSName в приоритете, CN — только если SAN нет. */
    private fun hostnameMatches(expected: String, cert: java.security.cert.X509Certificate): Boolean {
        val names = mutableListOf<String>()
        runCatching {
            cert.subjectAlternativeNames?.forEach { entry ->
                // entry = [type, value]; тип 2 = dNSName, 7 = iPAddress
                if (entry.size >= 2 && (entry[0] == 2 || entry[0] == 7)) {
                    (entry[1] as? String)?.let { names += it }
                }
            }
        }
        if (names.isEmpty()) {
            runCatching {
                cert.subjectX500Principal.name
                    .split(",")
                    .firstOrNull { it.trim().startsWith("CN=") }
                    ?.substringAfter("CN=")
                    ?.let { names += it.trim() }
            }
        }
        return names.any { matchesPattern(expected, it) }
    }

    /** Совпадение с учётом одного левого wildcard-сегмента. */
    private fun matchesPattern(host: String, pattern: String): Boolean {
        val h = host.lowercase()
        val p = pattern.lowercase()
        if (p == h) return true
        if (!p.startsWith("*.")) return false
        val suffix = p.substring(1) // ".example.com"
        if (!h.endsWith(suffix)) return false
        val prefix = h.dropLast(suffix.length)
        // wildcard покрывает ровно одну метку и не покрывает пустую
        return prefix.isNotEmpty() && !prefix.contains('.')
    }

    private fun runDelegatedTasks() {
        var t = engine.delegatedTask
        while (t != null) {
            t.run()
            t = engine.delegatedTask
        }
    }

    private fun mapStatus(r: SSLEngineResult): State = when (r.status) {
        SSLEngineResult.Status.OK -> when (r.handshakeStatus) {
            SSLEngineResult.HandshakeStatus.NEED_WRAP -> State.WANT_WRITE
            SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> State.WANT_READ
            SSLEngineResult.HandshakeStatus.NEED_TASK -> State.WANT_READ // re-probe after runDelegatedTasks
            SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING,
            SSLEngineResult.HandshakeStatus.FINISHED,
            -> State.OK
            else -> State.WANT_READ
        }
        SSLEngineResult.Status.BUFFER_UNDERFLOW -> State.WANT_READ
        SSLEngineResult.Status.BUFFER_OVERFLOW -> State.WANT_WRITE
        SSLEngineResult.Status.CLOSED -> State.CLOSED
    }
}
