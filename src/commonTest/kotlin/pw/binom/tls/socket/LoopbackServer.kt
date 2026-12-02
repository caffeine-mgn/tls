package pw.binom.tls.socket

import kotlinx.io.Sink
import kotlinx.io.Source

/**
 * Loopback TCP-пара для тестов TLS. Объявление — общее, транспорт — платформенный.
 *
 * ## Почему транспорт разный, а не один ktor
 *
 * `TlsConnection.read/write` — БЛОКИРУЮЩИЙ API. Его мост через kotlinx-io
 * (`asSource()`/`asSink()`) работает нормально, только если под ним лежит
 * блокирующий транспорт. Если под ним suspend-канал ktor
 * (`openReadChannel().asSource()`), то каждое чтение внутри уходит в
 * `runBlocking` — и тогда `withTimeout` в тесте не срабатывает, потому что
 * таймеру негде исполниться: поток занят вложенным `runBlocking`.
 *
 * Симптом (проверено дампом потоков, 30.11.2026): `jvmTest` примерно раз из
 * трёх на холодном старте висит до таймаута Gradle, все тесты при этом
 * PASSED, а в стеке «Test worker … parking to wait for BlockingCoroutine»
 * внутри `ByteReadChannelSource.readAtMostTo`.
 *
 * Поэтому:
 *  - **JVM** (`jvmTest`): настоящий `java.net.Socket` — блокирующий, как и
 *    сам `TlsConnection`. Флак уходит по конструкции, а не по таймауту.
 *  - **натив** (`nativeTest`): ktor-network. `java.net` там нет, а BIO
 *    OpenSSL под ktor-каналом блокируется по-настоящему, вложенного
 *    `runBlocking` не возникает, флака не наблюдалось.
 */
expect class LoopbackServer : AutoCloseable {
    internal constructor()
    val port: Int

    /** Принять одно соединение. Блокирующий транспорт — вызывать из пула. */
    suspend fun accept(): LoopbackSocket

    override fun close()
}

expect class LoopbackSocket : AutoCloseable {
    internal constructor()
    fun source(): Source
    fun sink(): Sink

    /**
     * Потолок на блокирующее чтение/запись в миллисекундах (0 — без лимита).
     *
     * ⚠️ Это НЕ то же самое, что `withTimeout` в тесте. `TlsConnection.read`
     * блокирующий: он держит поток, suspend-точки внутри нет, и корутинный
     * таймер не может его прервать — `withTimeout` вокруг такого вызова просто
     * не срабатывает. Единственный механизм, который действительно прерывает
     * блокирующий сокетный вызов, — SO_TIMEOUT на самой сокете: по истечении
     * `read`/`write` бросают SocketTimeoutException, и тест падает с внятной
     * ошибкой вместо бесконечного ожидания.
     */
    fun setTimeout(ms: Int)

    override fun close()
}

/**
 * Диспетчер для СЕРВЕРНОЙ стороны теста.
 *
 * ⚠️ Обязан быть отдельным от клиентского. Клиент и сервер в тесте —
 * блокирующие: `TlsConnection.read/write` держат поток до конца операции.
 * Если оба живут в `Dispatchers.Default`, а ядер мало (на GitHub-раннере их
 * 2), серверная корутина не получает потока, пока клиент стоит в `write`.
 * Симптом на CI: `EOF during write` / `Unexpected EOF during read`, локально
 * на 8 ядрах не воспроизводится.
 */
expect fun serverDispatcher(): kotlinx.coroutines.CoroutineDispatcher

expect suspend fun loopbackServer(): LoopbackServer

expect suspend fun loopbackConnect(host: String = "127.0.0.1", port: Int): LoopbackSocket
