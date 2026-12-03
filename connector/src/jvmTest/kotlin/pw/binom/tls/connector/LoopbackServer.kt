package pw.binom.tls.connector

import kotlinx.io.Buffer
import kotlinx.io.RawSink
import kotlinx.io.RawSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.buffered
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * JVM-транспорт для тестов TLS: БЛОКИРУЮЩИЙ `java.net.Socket`.
 *
 * Обоснование выбора — в общем `LoopbackServer.kt` (`commonTest`). Кратко:
 * блокирующий мост `TlsConnection` нельзя вешать на suspend-канал ktor,
 * иначе `withTimeout` в тестах не срабатывает и `jvmTest` висит.
 */
actual class LoopbackServer actual constructor() : AutoCloseable {

    private lateinit var serverSocket: ServerSocket

    internal constructor(socket: ServerSocket) : this() {
        serverSocket = socket
    }

    actual val port: Int get() = serverSocket.localPort

    actual fun acceptBlocking(): LoopbackSocket = LoopbackSocket(serverSocket.accept())

    actual suspend fun accept(): LoopbackSocket {
        serverSocket.soTimeout = 10_000
        val socket = serverSocket.accept()
        socket.tcpNoDelay = true
        return LoopbackSocket(socket)
    }

    actual override fun close() {
        runCatching { serverSocket.close() }
    }
}

actual class LoopbackSocket actual constructor() : AutoCloseable {

    private lateinit var socket: Socket

    internal constructor(socket: Socket) : this() {
        this.socket = socket
    }

    actual fun source(): Source = socket.getInputStream().bufferedInput().asKotlinxSource()

    actual fun sink(): Sink = socket.getOutputStream().bufferedOutput().asKotlinxSink()

    actual fun setTimeout(ms: Int) {
        runCatching { socket.soTimeout = ms }
    }

    actual override fun close() {
        runCatching { socket.close() }
    }
}

/**
 * JVM: отдельный пул под серверную сторону теста.
 *
 * `Dispatchers.IO` — пул, рассчитанный на блокирующие операции (по умолчанию
 * 64 потока), он не конкурирует с `Dispatchers.Default` за ядра. Именно это
 * лечит гонку на 2-ядерном раннере: клиент стоит в блокирующем `write`, а
 * сервер обязан в это же время двигаться.
 */
actual fun serverDispatcher(): kotlinx.coroutines.CoroutineDispatcher =
    kotlinx.coroutines.Dispatchers.IO

/**
 * JVM: отдельный пул под клиентскую сторону теста.
 *
 * Тоже `Dispatchers.IO`, но НЕ тот же поток, что у сервера: обе стороны
 * блокирующие, и если посадить их на один поток, на 2-ядерном раннере они
 * душат друг друга (клиент ждёт ответа сервера, сервер не получает времени).
 */
actual fun clientDispatcher(): kotlinx.coroutines.CoroutineDispatcher =
    kotlinx.coroutines.Dispatchers.IO

/**
 * Жёсткий предел времени на блокирующий suspend-сценарий.
 *
 * ⚠️ `withTimeout` здесь бесполезен: вызов блокирующий, поток занят,
 * suspend-точки внутри нет — таймеру негде исполниться. Именно на этом
 * CI висел по 3 минуты вместо падения за 20 секунд.
 *
 * Поэтому сценарий уходит в отдельный поток, а вызывающий ждёт результат с
 * лимитом. Не уложился — получает внятное исключение, а не зависание.
 */
actual fun <T> runWithDeadline(timeoutMs: Long, body: suspend () -> T): T {
    val future = java.util.concurrent.CompletableFuture<Result<T>>()
    val thread = Thread {
        future.complete(runCatching { kotlinx.coroutines.runBlocking { body() } })
    }
    thread.isDaemon = true
    thread.name = "tls-test-deadline"
    thread.start()
    val result = try {
        future.get(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
    } catch (_: java.util.concurrent.TimeoutException) {
        throw IllegalStateException(
            "сценарий не завершился за $timeoutMs мс — зависание в блокирующем вызове",
        )
    }
    return result.getOrThrow()
}

/**
 * Блокирующее подключение к loopback — без корутин.
 *
 * Пара к [LoopbackServer.acceptBlocking]: тесты на настоящих OS-потоках не
 * имеют планировщика и не могут вызывать `suspend`-функции.
 */
actual fun loopbackConnectBlocking(host: String, port: Int): LoopbackSocket {
    val socket = Socket()
    socket.tcpNoDelay = true
    socket.connect(InetSocketAddress(host, port), 5_000)
    return LoopbackSocket(socket)
}

/** Блокирующее создание сервера — без корутин. */
actual fun loopbackServerBlocking(): LoopbackServer {
    val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
    serverSocket.reuseAddress = true
    return LoopbackServer(serverSocket)
}

actual suspend fun loopbackServer(): LoopbackServer {
    val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
    serverSocket.reuseAddress = true
    return LoopbackServer(serverSocket)
}

actual suspend fun loopbackConnect(host: String, port: Int): LoopbackSocket {
    val socket = Socket()
    socket.tcpNoDelay = true
    socket.connect(InetSocketAddress(host, port), 5_000)
    return LoopbackSocket(socket)
}

private fun InputStream.bufferedInput(): BufferedInputStream =
    this as? BufferedInputStream ?: BufferedInputStream(this)

private fun OutputStream.bufferedOutput(): BufferedOutputStream =
    this as? BufferedOutputStream ?: BufferedOutputStream(this)

/**
 * `InputStream` → kotlinx-io `Source`.
 *
 * Адаптер свой, а не `asSource()` из kotlinx-io-jvm: сигнатуры расширений
 * меняются между версиями, а тридцать строк здесь стабильны.
 */
private fun BufferedInputStream.asKotlinxSource(): Source = object : RawSource {
    private val buffer = ByteArray(BUFFER_SIZE)

    override fun readAtMostTo(sink: Buffer, byteCount: Long): Long {
        if (byteCount == 0L) return 0L
        val want = minOf(byteCount, buffer.size.toLong()).toInt()
        val read = read(buffer, 0, want)
        if (read <= 0) return -1L
        sink.write(buffer, 0, read)
        return read.toLong()
    }

    override fun close() {
        runCatching { this@asKotlinxSource.close() }
    }
}.buffered()

/** `OutputStream` → kotlinx-io `Sink`. */
private fun BufferedOutputStream.asKotlinxSink(): Sink = object : RawSink {
    private val scratch = ByteArray(BUFFER_SIZE)

    override fun write(source: Buffer, byteCount: Long) {
        var remaining = byteCount
        while (remaining > 0) {
            val chunk = minOf(remaining, scratch.size.toLong()).toInt()
            // Buffer.readAtMostTo(ByteArray, ...) — читаем ровно chunk байт
            val read = source.readAtMostTo(scratch, 0, chunk)
            if (read <= 0) break
            this@asKotlinxSink.write(scratch, 0, read)
            remaining -= read
        }
    }

    override fun flush() {
        this@asKotlinxSink.flush()
    }

    override fun close() {
        runCatching { this@asKotlinxSink.close() }
    }
}.buffered()

private const val BUFFER_SIZE = 16 * 1024

/** JVM: настоящий поток с фиксацией результата. */
private class JvmWorkerHandle(
    private val thread: Thread,
    private val failure: java.util.concurrent.atomic.AtomicReference<Throwable?>,
    private val done: java.util.concurrent.CountDownLatch,
) : pw.binom.tls.connector.WorkerHandle {
    override fun await(timeoutMs: Long): Throwable? {
        if (!done.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)) {
            throw IllegalStateException("работа не завершилась за $timeoutMs мс")
        }
        return failure.get()
    }
}

actual fun startWorker(name: String, body: () -> Unit): WorkerHandle {
    val failure = java.util.concurrent.atomic
        .AtomicReference<Throwable?>(null)
    val done = java.util.concurrent.CountDownLatch(1)
    val thread = Thread {
        try {
            body()
        } catch (e: Throwable) {
            failure.set(e)
        } finally {
            done.countDown()
        }
    }
    thread.isDaemon = true
    thread.name = name
    thread.start()
    return JvmWorkerHandle(thread, failure, done)
}
