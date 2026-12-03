/*
 * ⚠️ ОГРАНИЧЕНИЕ, найденное живым прогоном (30.11.2026).
 *
 * Все мосты ниже делегируют в БЛОКИРУЮЩИЕ `TlsConnection.read` и `write`.
 * Это нормально, когда транспорт блокирующий (`java.net.Socket`, блокирующий
 * BIO), но ЛОМАЕТСЯ, если `RawSource`/`RawSink` построены над suspend-каналом
 * ktor (`socket.openReadChannel().asSource()`): `readAtMostTo` внутри вызывает
 * `runBlocking`, то есть блокирует поток в ожидании suspend-операции.
 *
 * Симптом на тестах: `jvmTest` висит до таймаута Gradle, а дамп потоков
 * показывает «Test worker … parking to wait for BlockingCoroutine» внутри
 * `ByteReadChannelSource.readAtMostTo`. `withTimeout` в этом месте сработать
 * НЕ МОЖЕТ: таймеру негде исполниться, поток занят вложенным `runBlocking`.
 *
 * Правило: не смешивать блокирующий мост с ktor-каналом в одном потоке.
 * Если транспорт suspend — работать с `TlsConnection.read/write` напрямую
 * из корутины, либо завести блокирующий транспорт.
 */

package pw.binom.tls.connector

import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource

private const val BRIDGE_BUF_SIZE = 16 * 1024

/**
 * Возвращает [RawSource] поверх этого [TlsConnection].
 *
 * ## Почему `RawSource`, а не `Source`
 *
 * `Source` наследует `RawSource` и добавляет десяток удобных методов
 * (`readByte`, `readInt`, `request`, `exhausted`). Отдавать сразу `Source`
 * означало бы **навязать буферизацию**: `Source` буферизует внутри, и
 * вызывающий не может это отключить.
 *
 * Здесь отдаётся нижний уровень — два метода, никакой скрытой буферизации.
 * Нужны удобства — вызывающий делает `.buffered()` сам:
 *
 * ```kotlin
 * val source: Source = conn.asSource().buffered()
 * ```
 *
 * Чтение блокирующее и делегирует прямо в [TlsConnection.read]. Вызывать из
 * обычного потока или `Dispatchers.IO` — не из корутины на
 * single-threaded-диспетчере.
 *
 * Возвращённый `RawSource` **не владеет** [TlsConnection]: его `close()` не
 * закрывает TLS-сессию. Закрывать нужно явно.
 */
fun TlsConnection.asSource(): RawSource = object : RawSource {
    private val scratch = ByteArray(BRIDGE_BUF_SIZE)

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        require(byteCount >= 0) { "byteCount: $byteCount" }
        if (byteCount == 0L) return 0L
        val want = byteCount.coerceAtMost(scratch.size.toLong()).toInt()
        val n = this@asSource.read(scratch, 0, want)
        if (n <= 0) return -1L
        sink.write(scratch, 0, n)
        return n.toLong()
    }

    override fun close() {
        // не закрываем нижележащий TlsConnection — см. KDoc
    }
}

/**
 * Возвращает [RawSink] поверх этого [TlsConnection].
 *
 * ⚠️ Именно `RawSink`, а не `Sink`, и это принципиально. Прежняя версия
 * возвращала `.buffered()` — и `flush()` не доходил до TLS: байты лежали в
 * буфере `Sink`, собеседник их не получал и упирался в свой `SO_TIMEOUT`.
 * Это был дефект API, а не теста: снаружи он выглядел как «сервер ничего не
 * получил», и искать причину приходилось в таймингах.
 *
 * `RawSink.flush()` здесь честный: у TLS нет отдельного «сброса» — каждая
 * запись уже уходит отдельной TLS-записью, поэтому flush ничего не делает и
 * ничего не теряет.
 *
 * Запись блокирующая, делегирует в [TlsConnection.write]. `RawSink` не
 * владеет соединением: `close()` не закрывает TLS-сессию.
 */
fun TlsConnection.asSink(): RawSink = object : RawSink {
    private val scratch = ByteArray(BRIDGE_BUF_SIZE)

    override fun write(source: Buffer, byteCount: Long) {
        require(byteCount >= 0) { "byteCount: $byteCount" }
        var remaining = byteCount
        while (remaining > 0) {
            val want = remaining.coerceAtMost(scratch.size.toLong()).toInt()
            val got = source.readAtMostTo(scratch, 0, want)
            if (got <= 0) error("Buffer exhausted: wanted $want, got $got")
            this@asSink.write(scratch, 0, got)
            remaining -= got
        }
    }

    /**
     * У TLS нет отдельного «flush»: каждая запись уже отправлена в транспорт
     * как TLS-запись. Метод существует ради контракта [RawSink] и намеренно
     * ничего не делает — терять тут нечего.
     */
    override fun flush() {
        // no-op: см. KDoc
    }

    override fun close() {
        // не закрываем нижележащий TlsConnection — см. KDoc
    }
}
