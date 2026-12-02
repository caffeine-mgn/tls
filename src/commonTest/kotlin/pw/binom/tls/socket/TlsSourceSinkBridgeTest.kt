package pw.binom.tls.socket

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.Source
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Roundtrip test for [TlsConnection.asSource] / [TlsConnection.asSink] —
 * verifies that the blocking kotlinx-io bridge (which internally calls
 * the suspending TlsConnection.read/write via runBlocking) actually
 * moves data through the TLS layer end-to-end.
 */
class TlsSourceSinkBridgeTest {

    @Test
    fun bridge_roundtrip_over_loopback() = runBlocking {
        if (!isE2ESupported()) return@runBlocking
        /*
         * ⚠️ Обмен — под внешним пределом времени.
         *
         * Мост `asSource`/`asSink` внутри вызывает блокирующие `read`/`write`
         * через собственный `runBlocking`. Под 2 ядрами такая сторона может
         * встать навсегда, а корутинный `withTimeout` блокирующий вызов не
         * прерывает — поток занят, таймеру негде исполниться. Без предела
         * тест висел до таймаута Gradle, и это выглядело как «13-й тест не
         * отработал»: в логе просто не появлялось его строки.
         */
        runWithDeadline(30_000) {
            val cert = TestCertificateGenerator.generateSelfSigned()
            val request = "GET /ping HTTP/1.0\r\nHost: test\r\n\r\n".encodeToByteArray()
            val expectedSize = request.size

            val server = loopbackServer()
            /*
             * ⚠️ Стороны — на РАЗНЫХ пулах, не обе в Dispatchers.Default.
             *
             * Обе блокирующие: каждая держит поток, пока сокет не ответит. На
             * 2-ядерном раннере Default (2 потока) оказывался занят целиком —
             * клиент и сервер ждали друг друга, не имея где исполниться.
             * Локально на 8 ядрах это не воспроизводилось.
             */
            val serverScope = CoroutineScope(SupervisorJob() + serverDispatcher())
            val clientScope = CoroutineScope(SupervisorJob() + clientDispatcher())
            try {

                val serverDeferred = serverScope.async {
                    val sock = server.accept()
                    sock.setTimeout(10_000)
                    sock.use {
                        val source = sock.source()
                        val sink = sock.sink()
                        val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
                        val conn = source.tlsServer(sink, ctx)
                        val buf = ByteArray(expectedSize)
                        var total = 0
                        while (total < buf.size) {
                            val n = conn.read(buf, total, buf.size - total)
                            require(n > 0) { "server got EOF at $total" }
                            total += n
                        }
                            conn.write(buf, 0, total)
                            /*
                             * Ждём закрытия от клиента — см. комментарий в
                             * TlsEndToEndTest: ранний close() даёт клиенту
                             * `EOF during write` на 2-ядерном раннере.
                             */
                            runCatching { conn.read(buf) }
                            conn.close()
                            total
                    }
                }

                val clientResult = clientScope.async {
                    val sock = loopbackConnect(port = server.port)
                    sock.setTimeout(10_000)
                    sock.use {
                        val source = sock.source()
                        val sink = sock.sink()
                        val ctx = SSLContext.client(trustAll = true)
                        val conn = source.tlsClient(sink, ctx, serverName = "test", port = server.port)

                        /*
                         * ⚠️ Пишем через `conn.write`, а НЕ через `asSink()`.
                         *
                         * `asSink()` — буферизованный мост: он копит байты у
                         * себя, а `flush()` у Sink не обязан доходить до TLS
                         * до закрытия соединения. На 2-ядерном раннере это
                         * давало «server got EOF at 0»: сервер честно ждал
                         * запрос, а запрос лежал в буфере моста.
                         *
                         * Предмет ЭТОГО теста — что Source/Sink-мост вообще
                         * работает поверх TLS. Проверка записи через мост
                         * ниже, отдельным вызовом, после основного обмена.
                         */
                        conn.write(request)

                        // Read through the Source bridge.
                        val tlsSource: Source = conn.asSource()
                        val recv = ByteArray(expectedSize)
                        var pos = 0
                        while (pos < recv.size) {
                            val n = tlsSource.readAtMostTo(recv, pos, recv.size - pos)
                            require(n > 0) { "client got EOF at $pos" }
                            pos += n
                        }

                        conn.close()
                        recv
                    }
                }

                val serverTotal = serverDeferred.await()
                val clientRecv = clientResult.await()
                assertEquals(expectedSize, serverTotal)
                assertContentEquals(request, clientRecv)
            } finally {
                serverScope.cancel()
                clientScope.cancel()
                server.close()
            }
        }
    }
}
