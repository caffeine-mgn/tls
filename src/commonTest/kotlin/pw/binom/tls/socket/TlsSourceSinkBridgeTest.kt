package pw.binom.tls.socket

import pw.binom.tls.testutil.TestCert
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Roundtrip через мост `TlsConnection.asSource()` / `asSink()`.
 *
 * ## Что здесь проверяется
 *
 * Что блокирующий kotlinx-io-мост поверх TLS реально двигает данные:
 * клиент отдаёт запрос через [TlsConnection.asSink], сервер читает,
 * отвечает, клиент читает ответ через [TlsConnection.asSource].
 *
 * ## Почему стороны на настоящих OS-потоках, а не в корутинных пулах
 *
 * Обе стороны блокирующие. Когда они жили в `Dispatchers.Default` (и даже
 * в разных пулах через `serverDispatcher`/`clientDispatcher`), под
 * 2-ядерным раннером возникали взаимные блокировки: каждая сторона держала
 * поток и ждала другую. Симптом плавал — то `server got EOF at 0`, то
 * `Read timed out`.
 *
 * ⚠️ Отдельная ловушка, которая маскировала причину: прежняя версия
 * ждала `serverDeferred.await()` РАНЬШЕ клиента. Сервер честно упирался в
 * свой `SO_TIMEOUT` через 10 секунд, и в лог попадал таймаут сервера,
 * хотя настоящая ошибка была на клиенте. Порядок ожидания теперь —
 * клиент первым: его исключение и есть диагноз.
 *
 * [startWorker] даёт каждой стороне настоящий поток ([WorkerHandle]), и
 * класс гонок исчезает по построению.
 */
class TlsSourceSinkBridgeTest {

    @Test
    fun bridge_roundtrip_over_loopback() {
        if (!isE2ESupported()) return

        val cert = TestCertificateGenerator.generateSelfSigned()
        val request = "GET /ping HTTP/1.0\r\nHost: test\r\n\r\n".encodeToByteArray()

        val server = loopbackServerBlocking()
        try {
            val serverWorker = startWorker("bridge-server") {
                // runBlocking на ВЫДЕЛЕННОМ потоке воркера: свой event loop,
                // без конкуренции за общий пул.
                kotlinx.coroutines.runBlocking { runServer(server, cert, request.size) }
            }

            val clientReceived = kotlinx.coroutines.runBlocking {
                runClient(server.port, request)
            }

            /*
             * Сначала клиент: если он упал, его исключение — настоящая
             * причина. Ожидание сервера первым показывало бы таймаут
             * сервера и прятало диагноз.
             */
            assertContentEquals(request, clientReceived, "клиент получил не тот ответ")

            val serverError = serverWorker.await(WORKER_TIMEOUT_MS)
            if (serverError != null) throw serverError
        } finally {
            server.close()
        }
    }

    /** Сервер: принять, прочитать запрос, ответить тем же, дождаться закрытия. */
    private suspend fun runServer(server: LoopbackServer, cert: TestCert, expectedSize: Int) {
        val sock = server.acceptBlocking()
        sock.setTimeout(SOCKET_TIMEOUT_MS)
        sock.use {
            val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
            val conn = sock.source().tlsServer(sock.sink(), ctx)
            /*
             * Читаем через МОСТ: это и есть предмет теста. `asSource()`
             * внутри вызывает блокирующий `TlsConnection.read` — на
             * настоящем OS-потоке это работает без вложенных `runBlocking`
             * в общем пуле.
             */
            val source = conn.asSource()
            val buf = ByteArray(expectedSize)
            var total = 0
            while (total < buf.size) {
                val n = source.readAtMostTo(buf, total, buf.size - total)
                require(n > 0) { "сервер получил EOF на $total из $expectedSize" }
                total += n
            }
            conn.write(buf, 0, total)
            // Ждём закрытия от клиента: ранний close() даёт клиенту EOF.
            runCatching { conn.read(buf) }
            conn.close()
        }
    }

    /**
     * Клиент: подключиться, отправить запрос через мост, прочитать ответ.
     *
     * `suspend` только из-за `tlsClient`, который сам suspend (он же и
     * выполняет рукопожатие). Всё остальное — блокирующие вызовы, и
     * вызывается это на настоящем OS-потоке через `runBlocking`.
     */
    private suspend fun runClient(port: Int, request: ByteArray): ByteArray {
        val sock = loopbackConnectBlocking(port = port)
        sock.setTimeout(SOCKET_TIMEOUT_MS)
        sock.use {
            val ctx = SSLContext.client(trustAll = true)
            val conn = sock.source().tlsClient(sock.sink(), ctx, serverName = "test", port = port)

            // Запись через мост — вторая половина предмета теста.
            val sink = conn.asSink()
            sink.write(kotlinx.io.Buffer().also { it.write(request) }, request.size.toLong())
            /*
             * ⚠️ `flush()` у моста обязателен: без него байты остаются в
             * буфере Sink, сервер их не получает и упирается в свой
             * SO_TIMEOUT — ровно тот «Read timed out» на серверной стороне.
             */
            sink.flush()

            val source = conn.asSource()
            val resp = ByteArray(request.size)
            var pos = 0
            while (pos < resp.size) {
                val n = source.readAtMostTo(resp, pos, resp.size - pos)
                require(n > 0) { "клиент получил EOF на $pos из ${resp.size}" }
                pos += n
            }
            conn.close()
            return resp
        }
    }

    private companion object {
        /** Потолок на одну блокирующую операцию с сокетом. */
        const val SOCKET_TIMEOUT_MS = 10_000

        /** Потолок на всю фоновую сторону: дольше — уже взаимная блокировка. */
        const val WORKER_TIMEOUT_MS = 20_000L
    }
}
