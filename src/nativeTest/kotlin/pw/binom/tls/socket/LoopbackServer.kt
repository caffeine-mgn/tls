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
import kotlinx.coroutines.launch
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

    /**
     * Натив: блокирующий accept.
     *
     * Тесты на нативе идут одним потоком и корутинного планировщика не имеют,
     * поэтому `acceptBlocking` обязана быть настоящей, а не заглушкой.
     */
    actual fun acceptBlocking(): LoopbackSocket =
        kotlinx.coroutines.runBlocking { accept() }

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

    /*
     * На нативе у ktor-сокета нет аналога SO_TIMEOUT, а BIO OpenSSL
     * блокируется по-настоящему: тест mTLS вставал навсегда (поймано на CI —
     * прошли 6 тестов из 9, дальше kill по timeout).
     *
     * Корутинный withTimeout здесь бесполезен по той же причине, что и на JVM:
     * внутри блокирующий вызов без suspend-точек. Зато на нативе доступен
     * `kotlinx.coroutines.runBlocking` в отдельном потоке — поэтому сторож
     * запускается через него и закрывает сокет по истечении срока. Закрытие
     * разблокирует чтение/запись ошибкой, и тест падает вместо зависания.
     */
    private var watchdogJob: kotlinx.coroutines.Job? = null
    /*
     * ⚠️ НЕ Dispatchers.Default.
     *
     * Гонка, из-за которой mTLS висел на раннере 120 секунд: клиент и сервер
     * блокирующие, оба занимают по потоку из Default. На 2-ядерном раннере
     * это ВЕСЬ пул — сторож из того же пула не получает потока и не успевает
     * ничего закрыть. Таймаут, который не может сработать, — это не таймаут.
     *
     * Отдельный пул на 1 поток решает: сторож независим от занятости теста.
     */
    private val watchdogScope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() +
            @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
            kotlinx.coroutines.newSingleThreadContext("tls-test-watchdog"),
    )

    actual fun setTimeout(ms: Int) {
        if (ms <= 0) return
        watchdogJob?.cancel()
        watchdogJob = watchdogScope.launch {
            kotlinx.coroutines.delay(ms.toLong())
            runCatching { socket.close() }
        }
    }

    actual override fun close() {
        watchdogJob?.cancel()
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
 * Натив: ОТДЕЛЬНЫЙ OS-поток под серверную сторону.
 *
 * ⚠️ Здесь была главная причина, по которой mTLS висел на раннере 120 секунд.
 *
 * Клиент и сервер в тесте блокирующие: каждый держит поток, пока сокет не
 * ответит. Пока обе стороны жили в `Dispatchers.Default`, на 2-ядерном
 * раннере этот пул (2 потока) оказывался занят целиком, и серверная корутина
 * не получала процессорного времени, пока клиент стоял в блокирующем
 * вызове. Взаимная блокировка: клиент ждёт сервер, сервер ждёт потока.
 *
 * На 8 ядрах локально этого не видно — потоки есть. Воспроизводилось только
 * на раннере, поэтому столько времени и ушло на диагностику.
 *
 * `newSingleThreadContext` даёт настоящий отдельный поток вне общего пула:
 * сервер гарантированно движется независимо от клиента.
 */
@OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
actual fun serverDispatcher(): kotlinx.coroutines.CoroutineDispatcher =
    kotlinx.coroutines.newSingleThreadContext("tls-test-server")

actual suspend fun loopbackServer(): LoopbackServer {
    val selector = SelectorManager()
    val scope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default,
    )
    val server = aSocket(selector).tcp().bind("127.0.0.1", 0)
    return LoopbackServer(selector, server, scope)
}
