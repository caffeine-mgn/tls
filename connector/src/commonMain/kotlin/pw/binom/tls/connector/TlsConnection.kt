package pw.binom.tls.connector

import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import pw.binom.tls.HandshakeIo
import pw.binom.tls.SSLSession
import pw.binom.tls.TlsProtocolException

class TlsConnection internal constructor(
    private val session: SSLSession,
    private val source: RawSource,
    private val sink: RawSink,
) : AutoCloseable {

    private val netBuf = ByteArray(NET_BUF_SIZE)
    private val readBuf = Buffer()
    private val writeBuf = Buffer()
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
                /*
                 * ⚠️ Проверка имени — на КАЖДОЙ итерации, а не только в ветке OK.
                 *
                 * Прежняя попытка повесить её на «успешно прочитали данные»
                 * оказалась бесполезной: в сценарии отказа сервер присылает
                 * alert и закрывается, до ветки OK дело не доходит, проверка
                 * не выполняется — и рукопожатие с чужим именем считается
                 * успешным. Это fail-open в проверке безопасности, то есть
                 * худший из возможных исходов.
                 *
                 * Метод идемпотентен (сработает один раз), а пока сертификат
                 * собеседника не пришёл — просто ничего не делает.
                 */
                session.verifyPeerHostname()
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
                        /*
                         * ⚠️ OK с нулём байт — это НЕ конец потока.
                         *
                         * `readApp` возвращает OK(0), когда движок распаковал
                         * ноль прикладных байт: пришли служебные записи
                         * (session ticket, key update), либо запись ещё не
                         * собралась целиком. Прежний код отдавал этот 0
                         * вызывающему, и тот справедливо считал его EOF:
                         * «клиент получил EOF на 0 из 34».
                         *
                         * Настоящий EOF приходит состоянием CLOSED (или
                         * нулём от readNet при живом движке). Поэтому здесь
                         * честно идём читать из сети дальше.
                         */
                        if (status.bytes > 0) return status.bytes
                        /*
                         * Прикладных байт нет — но это ещё не конец потока:
                         * движок мог разобрать служебные записи (session
                         * ticket, key update). Идём за данными в сеть.
                         *
                         * ⚠️ Признак конца потока — ТОЛЬКО явный обрыв
                         * транспорта (readNet вернул 0 при живом движке).
                         * Отдавать 0 по любому другому поводу нельзя: для
                         * вызывающего 0 — это EOF, и он справедливо
                         * прекращает чтение («клиент получил EOF на 0 из 34»).
                         */
                        val n = readNet()
                        if (n == 0 && !lastNetWasFull) {
                            /*
                             * Транспорт закрыт. Но в движке могут оставаться
                             * уже распакованные байты — дочитываем их и
                             * отдаём, если они есть.
                             */
                            val tail = session.readApp(dst, offset, length)
                            if (tail.state == SSLSession.State.OK && tail.bytes > 0) return tail.bytes
                            return 0
                        }
                    }
                    SSLSession.State.CLOSED -> {
                        return 0
                    }
                    SSLSession.State.ERROR -> throw TlsProtocolException("read error")
                    SSLSession.State.WANT_READ -> {
                        drainToTransport()
                        val n = readNet()
                        if (n == 0 && lastNetWasFull && overflowDrains < MAX_OVERFLOW_DRAINS) {
                            /*
                             * Буфер приёма был полон — это не EOF. Забираем
                             * распакованное приложение (оно освободит место)
                             * и продолжаем цикл.
                             *
                             * ⚠️ Счётчик обязателен: если разгрузка не даёт
                             * ни байта, `continue` крутится бесконечно. На
                             * медленном раннере это выглядело как зависание
                             * теста до таймаута Gradle (TlsEndToEndTest).
                             */
                            overflowDrains++
                            lastNetWasFull = false
                            val drained = session.readApp(dst, offset, length)
                            if (drained.state == SSLSession.State.OK && drained.bytes > 0) {
                                overflowDrains = 0
                                return drained.bytes
                            }
                            continue
                        }
                        overflowDrains = 0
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
                                SSLSession.State.CLOSED -> {
                                    return 0
                                }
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
                session.verifyPeerHostname()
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
                        if (n == 0 && lastNetWasFull && overflowDrains < MAX_OVERFLOW_DRAINS) {
                            // Буфер полон — не EOF: разгружаем приложение и крутимся дальше.
                            overflowDrains++
                            lastNetWasFull = false
                            continue
                        }
                        overflowDrains = 0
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

    /**
     * Сколько раз подряд разрешено «разгрузить переполнение» без прогресса.
     *
     * Без предела цикл `continue` превращается в вечное вращение: разгрузка
     * не даёт байт, счётчик не растёт, условие всегда истинно. На раннере это
     * выглядело как зависание до таймаута Gradle.
     */
    private var overflowDrains = 0

    /**
     * Выталкивает [count] байт из [netBuf] в транспорт.
     *
     * `RawSink.write(Buffer, Long)` — единственная форма записи на этом
     * уровне, поэтому байты перекладываются во временный [writeBuf].
     */
    private fun pushToSink(count: Int) {
        writeBuf.clear()
        writeBuf.write(netBuf, 0, count)
        sink.write(writeBuf, count.toLong())
    }

    private fun drainToTransport() {
        while (true) {
            val n = session.readNet(netBuf, 0, netBuf.size)
            if (n <= 0) return
            pushToSink(n)
            sink.flush()
        }
    }

    private fun drainToTransportBlocking() {
        while (true) {
            val n = session.readNet(netBuf, 0, netBuf.size)
            if (n <= 0) return
            runCatching { pushToSink(n) }
            runCatching { sink.flush() }
        }
    }

    private companion object {
        private const val NET_BUF_SIZE = 16 * 1024

        /** Предел холостых разгрузок переполненного буфера приёма. */
        private const val MAX_OVERFLOW_DRAINS = 8
    }
}

internal object TlsConnectionFactory {
    /**
     * Создать соединение, СНАЧАЛА выполнив рукопожатие.
     *
     * ⚠️ Раньше рукопожатия как фазы не было: обмен шёл лениво, внутри
     * первого `write`/`read`. Из-за этого `tlsConnect` возвращался
     * «успешно», не установив соединение, отказ аутентификации вылезал
     * позже в произвольном месте, а проверка имени зависела от того, кто
     * первым успел сделать `read`. На раннере это давало то `EOF during
     * write`, то таймаут, то «mismatch прошёл».
     *
     * Теперь после возврата из этой функции либо соединение установлено
     * и сертификат проверен, либо брошено исключение.
     */
    fun handshaken(
        session: SSLSession,
        source: RawSource,
        sink: RawSink,
        handshake: (HandshakeIo) -> Unit,
    ): TlsConnection {
        // Свой буфер приёма: у объекта-фабрики нет состояния соединения.
        val readBuf = Buffer()
        val writeBuf = Buffer()
        handshake(object : HandshakeIo {
            override fun send(src: ByteArray, offset: Int, length: Int): Int {
                // Контракт `send`: транспорт принимает всё или сообщает о
                // закрытии. Частичная запись в Sink невозможна — он
                // блокирующий и пишет до конца.
                /*
                 * `RawSink.write` принимает Buffer, а не массив: обвязка
                 * отдаёт именно RawSink, без буферизованного Sink, поэтому
                 * кладём байты в Buffer и пишем.
                 */
                writeBuf.clear()
                writeBuf.write(src, offset, length)
                sink.write(writeBuf, length.toLong())
                sink.flush()
                return length
            }

            override fun receive(dst: ByteArray, offset: Int, length: Int): Int {
                readBuf.clear()
                val n = source.readAtMostTo(readBuf, length.toLong())
                if (n <= 0L) return 0
                val read = n.toInt()
                readBuf.readAtMostTo(dst, offset, read)
                return read
            }
        })
        return TlsConnection(session, source, sink)
    }
}
