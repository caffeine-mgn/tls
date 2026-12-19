package pw.binom.tls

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

    /** Предел итераций рукопожатия: защита от вечного цикла. */
    private val maxHandshakeIterations = 4096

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

    /**
     * Доводит рукопожатие до конца, гоняя байты через [net].
     *
     * Цикл простой и намеренно «глупый»: пока статус WANT_READ/WANT_WRITE —
     * отдаём накопленное в транспорт и/или подкладываем принятое. Именно
     * этого не хватало: без явной фазы первый `write` приложения уходил в
     * WANT_READ, читал из сети и блокировался на данных, которых собеседник
     * ещё не послал, — тупик по построению.
     */
    /**
     * Доводит рукопожатие до конца, гоняя байты через [net].
     *
     * ## Почему локальные буферы, а не `netOut`/`netIn`
     *
     * У полей класса есть ЖЁСТКИЕ инварианты режимов (`netOut` после
     * `readNet` всегда в режиме записи, `appOut` — только после `flip`).
     * Первая версия этого метода переиспользовала их и поломала инварианты:
     * `wrap` получал буфер не в том режиме и молча отдавал 0 байт, а
     * `NEED_WRAP` без отдачи принимался за аварию. Рукопожатие падало на
     * первом же шаге клиента.
     *
     * Локальные буферы этой фазы ни с чем не пересекаются: рукопожатие —
     * отдельный этап жизни соединения, и его буферы живут только здесь.
     */
    actual fun handshake(net: HandshakeIo) {
        engine.beginHandshake()

        val hsOut = ByteBuffer.allocateDirect(packetBufSize * 2)
        /*
         * ⚠️ `hsIn` живёт В РЕЖИМЕ ЧТЕНИЯ между итерациями и НЕ очищается
         * вслепую. TLS-запись может прийти по частям: `unwrap` съедает
         * сколько смог, остаток обязан дождаться следующего вызова. Прежняя
         * версия делала `clear()` на каждой итерации и теряла этот остаток —
         * рукопожатие вставало, собеседник видел EOF, тест падал то
         * «транспорт закрыт», то по таймауту.
         */
        /*
         * ⚠️ Вход рукопожатия — ПОСТОЯННЫЙ netIn, а не локальный буфер.
         *
         * Это и был дефект, из-за которого мост падал на второй итерации.
         * При TLS 1.3 клиент шлёт `Finished` и первые прикладные данные
         * ОДНОЙ пачкой. Сервер читает эту пачку в локальный буфер, разбирает
         * `Finished`, рукопожатие объявляется завершённым — и функция
         * возвращается. Остаток (уже расшифрованный `AppData`) умирает вместе
         * с локальной переменной: следующий `readApp` смотрит в нетронутый
         * `netIn`, видит пустоту и ждёт байты, которых собеседник уже не
         * пошлёт. Снаружи это «сервер ничего не получил» + таймаут у клиента.
         *
         * На итерации 0 этого не случалось: клиент шёл по полному
         * рукопожатию, и данные приезжали отдельной записью. Поэтому дефект
         * выглядел как флак «второго соединения» и не воспроизводился на
         * быстрой машине.
         *
         * Инвариант `netIn` («flip» — режим чтения, когда в нём лежат
         * неразобранные байты) при этом сохраняется: рукопожатие живёт до
         * первого `readApp`, и никто другой `netIn` в это время не трогает.
         */
        val hsIn = ByteBuffer.allocate(packetBufSize * 2)
        hsIn.flip()
        val hsApp = ByteBuffer.allocate(appBufSize)
        // Источник для wrap в фазе рукопожатия ВСЕГДА пуст: прикладных
        // данных ещё нет, wrap производит только служебные записи.
        val noApp = ByteBuffer.allocate(0)

        fun flushOut() {
            hsOut.flip()
            while (hsOut.hasRemaining()) {
                val tmp = ByteArray(hsOut.remaining())
                val n = hsOut.remaining()
                hsOut.get(tmp, 0, n)
                var off = 0
                while (off < n) {
                    val sent = net.send(tmp, off, n - off)
                    if (sent <= 0) throw TlsProtocolException("транспорт не принимает данные рукопожатия")
                    off += sent
                }
            }
            hsOut.clear()
        }

        var iterations = 0
        while (true) {
            if (iterations++ > maxHandshakeIterations) {
                throw TlsProtocolException(
                    "рукопожатие не завершилось за $maxHandshakeIterations итераций",
                )
            }
            when (engine.handshakeStatus) {
                javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                    flushOut()
                    hsOut.clear()
                    val r = engine.wrap(noApp, hsOut)
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw TlsProtocolException("движок закрыт во время рукопожатия")
                    }
                    /*
                     * Прогресс обязателен: если wrap не произвёл байт и не
                     * сменил статус, дальше будет вечное вращение.
                     */
                    if (r.bytesProduced() == 0 &&
                        engine.handshakeStatus ==
                        javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_WRAP
                    ) {
                        throw TlsProtocolException("рукопожатие застряло на NEED_WRAP без прогресса")
                    }
                    flushOut()
                }

                javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                    flushOut()
                    // Дочитываем ТОЛЬКО когда в буфере действительно пусто.
                    if (!hsIn.hasRemaining()) {
                        hsIn.clear()
                        val n = net.receive(hsIn.array(), 0, hsIn.capacity())
                        if (n <= 0) throw TlsProtocolException("транспорт закрыт во время рукопожатия")
                        hsIn.position(0)
                        hsIn.limit(n)
                    }
                    hsApp.clear()
                    val before = hsIn.remaining()
                    val r = engine.unwrap(hsIn, hsApp)
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw TlsProtocolException("собеседник закрыл соединение во время рукопожатия")
                    }
                    if (r.status == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        /*
                         * Запись пришла не целиком: дочитываем остаток, не
                         * трогая уже принятые байты.
                         */
                        hsIn.compact()
                        val n = net.receive(hsIn.array(), hsIn.position(), hsIn.remaining())
                        if (n <= 0) throw TlsProtocolException("транспорт закрыт во время рукопожатия")
                        hsIn.position(hsIn.position() + n)
                        hsIn.flip()
                    }
                    flushOut()
                }

                javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                    while (true) {
                        val task = engine.delegatedTask ?: break
                        task.run()
                    }
                }

                javax.net.ssl.SSLEngineResult.HandshakeStatus.FINISHED -> {
                    flushOut()
                    verifyPeerHostnameAfterHandshake()
                    carryOverHandshakeInput(hsIn)
                    return
                }

                /*
                 * NOT_HANDSHAKING после beginHandshake означает, что
                 * рукопожатие уже завершено (движок отдал FINISHED на прошлой
                 * итерации) либо не требует обмена. Проверяем и выходим.
                 */
                javax.net.ssl.SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING -> {
                    flushOut()
                    verifyPeerHostnameAfterHandshake()
                    carryOverHandshakeInput(hsIn)
                    return
                }

                javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_UNWRAP_AGAIN -> {
                    // Данные уже в движке — просто продолжаем разбор.
                    hsApp.clear()
                    val r = engine.unwrap(hsIn, hsApp)
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw TlsProtocolException("собеседник закрыл соединение во время рукопожатия")
                    }
                    flushOut()
                }
            }
        }
    }

    /**
     * Переносит неразобранный остаток рукопожатия в постоянный [netIn].
     *
     * ## Зачем
     *
     * При TLS 1.3 клиент отправляет `Finished` и первые прикладные данные
     * ОДНОЙ пачкой. Сервер читает пачку в локальный буфер фазы рукопожатия,
     * разбирает `Finished`, объявляет рукопожатие завершённым и выходит из
     * функции. Остаток (уже лежащий в `hsIn` `AppData`) умирал вместе с
     * локальной переменной, а следующий `readApp` смотрел в нетронутый
     * `netIn`, видел пустоту и ждал байты, которых собеседник уже не
     * пришлёт. Снаружи: «сервер не получил запрос» + таймаут у клиента.
     *
     * На первом соединении этого не случалось — там клиент шёл полным
     * рукопожатием и данные приезжали отдельной записью. Поэтому дефект
     * выглядел как флак «второго соединения».
     *
     * ## Почему именно так
     *
     * `hsIn` — heap-буфер (нужен `.array()` в цикле приёма), а `netIn` —
     * direct. Копируем через временный массив и оставляем `netIn` в режиме
     * чтения: ровно тот инвариант, которого ждёт `readApp`.
     */
    private fun carryOverHandshakeInput(hsIn: ByteBuffer) {
        val leftover = hsIn.remaining()
        netIn.clear()
        if (leftover > 0) {
            val tmp = ByteArray(leftover)
            hsIn.get(tmp, 0, leftover)
            netIn.put(tmp, 0, leftover)
        }
        netIn.flip()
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
        } ?: return // сертификат ещё не пришёл — проверять нечего
        hostnameChecked = true
        if (!hostnameMatches(expectedHostname, peer)) {
            throw TLSHandshakeException(
                "сертификат выписан не на '$expectedHostname' — проверка имени не пройдена",
            )
        }
    }

    /**
     * Проверка имени ПОСЛЕ завершённого рукопожатия — fail-closed.
     *
     * ⚠️ Корень остаточного флака был здесь. [verifyHostnameOnce] при
     * отсутствии сертификата молча выходил (`?: return`), оставляя
     * `hostnameChecked = false`. Сертификата же может не быть ВООБЩЕ: при
     * TLS session resumption сервер не присылает Certificate, и JSSE не зовёт
     * TrustManager. Проверка тогда не выполнялась никогда, а соединение с
     * ЧУЖИМ именем считалось успешным — то самое «mismatch иногда PASSED».
     *
     * Здесь рукопожатие уже завершено, поэтому отсутствие сертификата —
     * не «ещё не пришёл», а «проверить невозможно»: это отказ.
     *
     * Возобновлённую сессию покрывает `peerCertificates`: JSSE отдаёт
     * сертификаты из кэша сессии, так что имя проверяется и в этом случае.
     */
    actual fun verifyPeerHostnameAfterHandshake() {
        if (expectedHostname.isNullOrEmpty() || hostnameChecked) return
        val peer = try {
            engine.session.peerCertificates.firstOrNull() as? java.security.cert.X509Certificate
        } catch (_: Throwable) {
            null
        } ?: throw TLSHandshakeException(
            "рукопожатие завершено, но сертификат собеседника недоступен — " +
                "проверить имя '$expectedHostname' невозможно (fail-closed)",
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
            /*
             * ⚠️ NEED_TASK — это НЕ «жди данных». Движок просит выполнить
             * делегированную задачу (на JVM — подпись/ключевой обмен), и пока
             * она не выполнена, `wrap`/`unwrap` возвращают ровно NEED_TASK.
             *
             * Раньше здесь возвращался WANT_READ, а задачи никто не запускал:
             * вызывающий (у нас — цикл транспорта, который зовёт только
             * writeApp/readApp/readNet/writeNet) видел WANT_READ, звал снова —
             * и вечно получал тот же NEED_TASK. Рукопожатие вставало навсегда
             * в одной фазе: `writeApp(...)->WANT_READ` × ∞.
             *
             * Задачи выполняем здесь же, а состояние пересчитываем по факту;
             * после них движку обычно снова нужна обёртка или развёртка.
             */
            SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                runDelegatedTasks()
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> State.WANT_WRITE
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> State.WANT_READ
                    SSLEngineResult.HandshakeStatus.FINISHED,
                    SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING,
                    -> State.OK
                    else -> State.WANT_READ
                }
            }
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
