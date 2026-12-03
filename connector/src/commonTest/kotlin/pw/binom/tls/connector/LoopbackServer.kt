package pw.binom.tls.connector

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

    /**
     * Принять одно соединение БЕЗ корутин.
     *
     * Нужен тестам, которые живут на настоящем OS-потоке ([startWorker]):
     * там нет ни планировщика, ни приостановки, и `suspend`-версия просто не
     * вызовется.
     */
    fun acceptBlocking(): LoopbackSocket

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

/**
 * Второй независимый поток для клиентской стороны тестов.
 *
 * Нужен по той же причине, что и [serverDispatcher]: обе стороны блокирующие,
 * и в общем пуле на 2-ядерном раннере они душат друг друга.
 */
expect fun clientDispatcher(): kotlinx.coroutines.CoroutineDispatcher

/**
 * Выполнить блокирующий сценарий с жёстким пределом времени.
 *
 * `withTimeout` здесь бесполезен: вызов блокирующий, поток занят, таймеру
 * негде исполниться. Нужен настоящий внешний потолок — отдельный поток +
 * ожидание с лимитом. Если сценарий не уложился, возвращается ошибка, а не
 * зависание до таймаута Gradle.
 */
expect fun <T> runWithDeadline(timeoutMs: Long, body: suspend () -> T): T

/**
 * Дескриптор фоновой работы на настоящем OS-потоке.
 *
 * Зачем не корутины: обе стороны TLS блокирующие, и на 2-ядерном раннере
 * корутинный пул (даже `Dispatchers.IO`) давал взаимные блокировки —
 * клиент и сервер ждали друг друга, тест висел до таймаута Gradle.
 * Настоящий поток такой класс гонок убирает: каждая сторона владеет своим
 * потоком по-настоящему, а не «одним из двух воркеров пула».
 */
interface WorkerHandle {
    /**
     * Дождаться завершения работы.
     *
     * @return null, если работа завершилась успешно; иначе — её ошибку.
     * @throws IllegalStateException, если работа не уложилась в [timeoutMs].
     */
    fun await(timeoutMs: Long): Throwable?
}

/** Запустить [body] на отдельном OS-потоке. */
expect fun startWorker(name: String, body: () -> Unit): WorkerHandle

/**
 * Создать loopback-сервер БЕЗ корутин.
 *
 * Пара к [LoopbackServer.acceptBlocking]: тесты, живущие на настоящем
 * OS-потоке, не имеют ни планировщика, ни приостановки.
 */
expect fun loopbackServerBlocking(): LoopbackServer

/** Подключиться к loopback БЕЗ корутин. */
expect fun loopbackConnectBlocking(host: String = "127.0.0.1", port: Int): LoopbackSocket
