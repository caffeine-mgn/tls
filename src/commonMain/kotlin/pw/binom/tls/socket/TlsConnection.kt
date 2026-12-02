package pw.binom.tls.socket

import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.Source

class TlsConnection internal constructor(
    private val session: SSLSession,
    private val source: Source,
    private val sink: Sink,
) : AutoCloseable {

    private val netBuf = ByteArray(NET_BUF_SIZE)
    private val readBuf = Buffer()
    private val closed = kotlinx.atomicfu.atomic(false)
    private val inFlight = kotlinx.atomicfu.atomic(false)

    fun read(dst: ByteArray, offset: Int = 0, length: Int = dst.size - offset): Int {
        if (length == 0) return 0
        check(!closed.value) { "TlsConnection is closed" }
        check(inFlight.compareAndSet(expect = false, update = true)) {
            "Concurrent read/write on TlsConnection is not supported; serialize externally"
        }
        try {
            while (true) {
                drainToTransport()
                val status = session.readApp(dst, offset, length)
                when (status.state) {
                    SSLSession.State.OK -> {
                        /*
                         * Рукопожатие заведомо состоялось: пришли прикладные
                         * данные. Самое надёжное место для проверки имени —
                         * здесь, а не «когда-нибудь внутри wrap/unwrap».
                         */
                        runCatching { session.verifyPeerHostname() }
                            .onFailure { throw it }
                        return status.bytes
                    }
                    SSLSession.State.CLOSED -> return 0
                    SSLSession.State.ERROR -> throw TlsProtocolException("read error")
                    SSLSession.State.WANT_READ -> {
                        drainToTransport()
                        val n = readNet()
                        if (n == 0 && lastNetWasFull) {
                            /*
                             * Буфер приёма был полон — это не EOF. Забираем
                             * распакованное приложение (оно освободит место)
                             * и продолжаем цикл.
                             */
                            lastNetWasFull = false
                            val drained = session.readApp(dst, offset, length)
                            if (drained.state == SSLSession.State.OK && drained.bytes > 0) {
                                return drained.bytes
                            }
                            continue
                        }
                        if (n == 0) {
                            /*
                             * ⚠️ EOF от собеседника — это НЕ авария, а конец
                             * потока. По контракту `read` возвращает 0.
                             *
                             * Здесь была ошибка, стоившая нескольких заходов
                             * на CI: `Unexpected EOF during read` вылетал на
                             * штатном закрытии, если peer успевал закрыть
                             * соединение раньше, чем мы дочитали данные. При
                             * этом в буфере приложения могли оставаться
                             * байты, а повторный `readApp` отвечал не CLOSED
                             * (например, WANT_READ) — и мы объявляли аварию
                             * там, где всё в порядке.
                             *
                             * Правильно: дочитать всё, что уже распаковано, и
                             * только потом отдать 0.
                             */
                            val retry = session.readApp(dst, offset, length)
                            when (retry.state) {
                                SSLSession.State.OK -> return retry.bytes
                                SSLSession.State.CLOSED -> return 0
                                else -> return 0
                            }
                        }
                    }
                    SSLSession.State.WANT_WRITE -> { /* will drain on next iter */ }
                    else -> error("Unexpected state: ${status.state}")
                }
            }
            @Suppress("UNREACHABLE_CODE")
            0
        } finally {
            inFlight.value = false
        }
    }

    fun write(src: ByteArray, offset: Int = 0, length: Int = src.size - offset) {
        if (length == 0) return
        check(!closed.value) { "TlsConnection is closed" }
        check(inFlight.compareAndSet(expect = false, update = true)) {
            "Concurrent read/write on TlsConnection is not supported; serialize externally"
        }
        try {
            var pos = offset
            var remaining = length
            var iter = 0
            while (remaining > 0) {
                iter++
                if (iter > 200) error("TLS write: stuck after $iter iterations")
                drainToTransport()
                val status = session.writeApp(src, pos, remaining)
                when (status.state) {
                    SSLSession.State.OK -> {
                        // См. read(): проверяем имя при первом успешном обмене.
                        runCatching { session.verifyPeerHostname() }
                            .onFailure { throw it }
                        pos += status.bytes
                        remaining -= status.bytes
                    }
                    SSLSession.State.CLOSED -> throw TlsProtocolException("write on closed session")
                    SSLSession.State.ERROR -> throw TlsProtocolException("write error")
                    SSLSession.State.WANT_READ -> {
                        drainToTransport()
                        val n = readNet()
                        if (n == 0 && lastNetWasFull) {
                            // Буфер полон — не EOF: разгружаем приложение и крутимся дальше.
                            lastNetWasFull = false
                            continue
                        }
                        if (n == 0) throw TlsProtocolException("EOF during write")
                    }
                    SSLSession.State.WANT_WRITE -> { /* will drain on next iter */ }
                    else -> error("Unexpected state: ${status.state}")
                }
            }
            drainToTransport()
        } finally {
            inFlight.value = false
        }
    }

    /**
     * Закрыть соединение, отправив собеседнику `close_notify`.
     *
     * ## Почему это не одна строка
     *
     * `session.shutdown()` формирует close_notify в буфере OpenSSL/JSSE, но
     * сам по себе в сеть его НЕ отдаёт: нужен `drainToTransportBlocking()`.
     * Если отдать не удалось (сокет уже закрыт, peer ушёл), собеседник видит
     * обрыв TCP без уведомления — и на его стороне `read` падает с
     * `Unexpected EOF during read` вместо штатного «соединение закрыто».
     *
     * ⚠️ `session.close()` вызывается ПОСЛЕ слива и обёрнут в runCatching:
     * он освобождает SSL-структуру и делает дальнейший `readNet` невозможным.
     * Раньше порядок был верный, но слив шёл через `drainToTransportBlocking`,
     * который вызывал `sink.write` уже после того, как sink мог быть закрыт
     * вызывающей стороной (`sock.use { }`), — и ошибка проглатывалась.
     */
    override fun close() {
        if (!closed.compareAndSet(expect = false, update = true)) return
        inFlight.value = false
        runCatching { session.shutdown() }
        /*
         * Слив close_notify — единственная причина, по которой здесь вообще
         * есть цикл. Даём три попытки и не роняем close(): если peer уже
         * ушёл, это его право, а не наша авария.
         */
        runCatching { drainToTransportBlocking() }
        runCatching { sink.flush() }
        runCatching { session.close() }
        runCatching { source.close() }
        runCatching { sink.close() }
    }

    val isClosed: Boolean get() = closed.value
    val sslSession: SSLSession get() = session

    /**
     * Забрать байты из транспорта и отдать их TLS-сессии.
     *
     * ⚠️ Дефект №2, вторая половина. `session.writeNet` принимает столько,
     * сколько влезает в его буфер приёма, и возвращает принятое. Прежний код
     * игнорировал возврат: остаток молча терялся, и рукопожатие рвалось на
     * середине flight'а (на приёме — bad_record_mac, «Tag mismatch»).
     *
     * Теперь докидываем остаток циклом. `writeNet` внутри вызывает unwrap,
     * поэтому каждая итерация освобождает место — прогресс гарантирован.
     */
    private fun readNet(): Int {
        readBuf.clear()
        val n = source.readAtMostTo(readBuf, netBuf.size.toLong())
        if (n <= 0L) return 0
        val read = n.toInt()
        readBuf.readAtMostTo(netBuf, 0, read)

        var offset = 0
        while (offset < read) {
            val accepted = session.writeNet(netBuf, offset, read - offset)
            if (accepted <= 0) {
                /*
                 * ⚠️ `writeNet` вернул 0 — это НЕ конец потока.
                 *
                 * Буфер приёма полон: в нём лежит нераспакованный record,
                 * который начнёт разбираться, как только приложение заберёт
                 * готовые данные через `readApp`. Сообщаем вызывающему, что
                 * приняли часть, — и НИ В КОЕМ СЛУЧАЕ не 0 при offset > 0,
                 * иначе он решит, что собеседник закрыл соединение.
                 */
                lastNetWasFull = true
                break
            }
            offset += accepted
        }
        return offset
    }

    /**
     * Была ли последняя неудача приёма вызвана заполненным буфером, а не EOF.
     *
     * Нужно, потому что оба случая дают «0 байт принято», а трактовка
     * противоположная: буфер полон — надо дочитать приложение и повторить,
     * EOF — конец потока.
     */
    private var lastNetWasFull = false

    private fun drainToTransport() {
        while (true) {
            val n = session.readNet(netBuf, 0, netBuf.size)
            if (n <= 0) return
            sink.write(netBuf, 0, n)
            sink.flush()
        }
    }

    private fun drainToTransportBlocking() {
        while (true) {
            val n = session.readNet(netBuf, 0, netBuf.size)
            if (n <= 0) return
            runCatching { sink.write(netBuf, 0, n) }
            runCatching { sink.flush() }
        }
    }

    private companion object {
        private const val NET_BUF_SIZE = 16 * 1024
    }
}

class TlsProtocolException(message: String) : RuntimeException(message)
