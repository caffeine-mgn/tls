package pw.binom.tls.socket

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.network.sockets.port
import io.ktor.utils.io.asSink
import io.ktor.utils.io.asSource
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.coroutines.cancel
import kotlinx.io.buffered

/**
 * Loopback TCP-пара для тестов на НАТИВЕ — через ktor-network.
 *
 * ## Почему натив и JVM разведены
 *
 * На JVM тестовая пара берётся из `jvmTest` и сидит на блокирующем
 * `java.net.Socket`: блокирующий мост `asSource()` нельзя вешать на
 * suspend-канал ktor — каждое чтение превращается во вложенный
 * `runBlocking`, и `withTimeout` не может сработать (тест висит до
 * таймаута Gradle). Подробности — в jvm-реализации.
 *
 * На нативе `java.net` нет, а ktor-канал там работает через обычный
 * блокирующий BIO под капотом, и такого флака не наблюдается — поэтому
 * здесь остаётся ktor, без дублирования сокетного кода на cinterop.
 */
actual class LoopbackServer actual constructor() : AutoCloseable {

    internal constructor(
        selector: SelectorManager,
        serverSocket: ServerSocket,
        scope: kotlinx.coroutines.CoroutineScope,
    ) : this() {
        this.selector = selector
        this.serverSocket = serverSocket
        this.scope = scope
    }

    private lateinit var selector: SelectorManager
    private lateinit var serverSocket: ServerSocket
    private lateinit var scope: kotlinx.coroutines.CoroutineScope

    actual val port: Int get() = serverSocket.port

    actual suspend fun accept(): LoopbackSocket {
        val socket: Socket = serverSocket.accept()
        return LoopbackSocket(socket, selector)
    }

    actual override fun close() {
        runCatching { serverSocket.close() }
        runCatching { selector.close() }
        runCatching { scope.cancel() }
    }
}

actual class LoopbackSocket actual constructor() : AutoCloseable {

    private lateinit var socket: Socket
    private var selector: SelectorManager? = null

    internal constructor(socket: Socket, selector: SelectorManager?) : this() {
        this.socket = socket
        this.selector = selector
    }

    actual fun source(): Source = socket.openReadChannel().asSource().buffered()
    actual fun sink(): Sink = socket.openWriteChannel(autoFlush = true).asSink().buffered()

    /** На нативе блокирующих зависаний не наблюдается — лимит не нужен. */
    actual fun setTimeout(ms: Int) = Unit

    actual override fun close() {
        runCatching { socket.close() }
        selector?.let { runCatching { it.close() } }
    }
}

actual suspend fun loopbackConnect(host: String, port: Int): LoopbackSocket {
    val selector = SelectorManager()
    val socket: Socket = aSocket(selector).tcp().connect(host, port)
    return LoopbackSocket(socket, selector)
}

/**
 * Натив: своего пула блокирующих потоков нет, но там и гонка не наблюдалась —
 * ktor-транспорт отдаёт потоки по требованию, а тесты на нативе идут в один
 * поток. Оставляем Default.
 */
actual fun serverDispatcher(): kotlinx.coroutines.CoroutineDispatcher =
    kotlinx.coroutines.Dispatchers.Default

actual suspend fun loopbackServer(): LoopbackServer {
    val selector = SelectorManager()
    val scope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default,
    )
    val server = aSocket(selector).tcp().bind("127.0.0.1", 0)
    return LoopbackServer(selector, server, scope)
}
