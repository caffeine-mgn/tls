package pw.binom.tls.connector

import pw.binom.tls.SSLContext
import pw.binom.tls.testutil.TestCert
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * Полный обмен через loopback: настоящее TLS-рукопожатие и настоящие байты.
 *
 * ## Почему здесь нет корутин
 *
 * `TlsConnection.read/write` — блокирующий API. Пока обе стороны жили в
 * корутинных пулах (`Dispatchers.Default`, потом `Dispatchers.IO`), под
 * 2-ядерным раннером возникали взаимные блокировки: клиент и сервер занимали
 * воркеры и ждали друг друга. Симптомы менялись от прогона к прогону —
 * `EOF during write`, `SocketTimeoutException`, зависание до таймаута Gradle,
 * и каждый «фикс» передвигал проблему на соседний сценарий.
 *
 * Причина не в TLS, а в модели исполнения: блокирующий вызов не должен жить
 * в пуле, рассчитанном на корутины. Здесь каждая сторона получает настоящий
 * OS-поток ([startWorker]), и класс гонок исчезает по построению.
 *
 * ⚠️ Диагностика, а не догадка: при взаимной блокировке тест падает за
 * [WORKER_TIMEOUT_MS] с внятным сообщением, а не висит 3 минуты.
 */
class TlsEndToEndTest {

    @Test
    fun e2e_over_loopback() {
        if (!isE2ESupported()) return
        val cert = TestCertificateGenerator.generateSelfSigned()
        val request = "GET /ping HTTP/1.0\r\nHost: test\r\n\r\n".encodeToByteArray()

        val server = loopbackServerBlocking()
        try {
            val serverWorker = startWorker("tls-e2e-server") {
                /*
                 * runBlocking ДОПУСТИМ здесь и только здесь: он исполняется на
                 * выделенном OS-потоке этого воркера и создаёт собственный
                 * event loop. Проблема была не в runBlocking как таковом, а в
                 * блокирующих вызовах внутри ОБЩЕГО пула (Dispatchers.Default
                 * / IO): там стороны отнимали друг у друга воркеры.
                 */
                kotlinx.coroutines.runBlocking { runServerBlocking(server, cert, request.size) }
            }

            val clientResult = kotlinx.coroutines.runBlocking {
                runClientBlocking(server.port, request)
            }

            val serverError = serverWorker.await(WORKER_TIMEOUT_MS)
            if (serverError != null) throw serverError

            assertContentEquals(request, clientResult, "клиент получил не тот ответ")
        } finally {
            server.close()
        }
    }

    /**
     * Сервер: принять одно соединение, прочитать запрос, вернуть его же.
     *
     * Порядок — прочитать → ответить → дождаться закрытия от клиента →
     * закрыться. Ранний `close()` после ответа давал клиенту `EOF during
     * write`: в TLS 1.3 клиентский `write` может уйти в WANT_READ (ожидание
     * пост-хендшейк тикета) и получить FIN от уже закрывшегося сервера.
     */
    private suspend fun runServerBlocking(server: LoopbackServer, cert: TestCert, expectedSize: Int) {
        val sock = server.acceptBlocking()
        sock.setTimeout(SOCKET_TIMEOUT_MS)
        sock.use {
            val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
            val conn = sock.source().tlsServer(sock.sink(), ctx)
            val buf = ByteArray(expectedSize)
            var total = 0
            while (total < buf.size) {
                val n = conn.read(buf, total, buf.size - total)
                require(n > 0) { "сервер получил EOF на $total из $expectedSize" }
                total += n
            }
            conn.write(buf, 0, total)
            // Ждём close_notify от клиента — не закрываемся первыми.
            runCatching { conn.read(buf) }
            conn.close()
        }
    }

    /** Клиент: подключиться, отправить запрос, прочитать эхо. */
    private suspend fun runClientBlocking(port: Int, request: ByteArray): ByteArray {
        val sock = loopbackConnectBlocking(port = port)
        sock.setTimeout(SOCKET_TIMEOUT_MS)
        sock.use {
            val ctx = SSLContext.client(trustAll = true)
            val conn = sock.source().tlsClient(sock.sink(), ctx, serverName = "test", port = port)
            conn.write(request)
            val resp = ByteArray(request.size)
            var pos = 0
            while (pos < resp.size) {
                val n = conn.read(resp, pos, resp.size - pos)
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
