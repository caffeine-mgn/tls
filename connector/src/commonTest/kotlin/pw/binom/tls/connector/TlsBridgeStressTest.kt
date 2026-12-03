package pw.binom.tls.connector

import kotlinx.io.buffered
import pw.binom.tls.SSLContext
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * Стресс roundtrip'а через мост: [ITERATIONS] обменов подряд в одном процессе.
 *
 * ## Зачем отдельный тест
 *
 * `TlsSourceSinkBridgeTest` падал примерно в 2 запусках из 3, но при
 * добавлении печатей — проходил. Это признак гонки: печать меняет тайминги.
 * Ждать удачного прогона бессмысленно, поэтому здесь обмен повторяется
 * много раз в ОДНОМ процессе. Гонка, случающаяся раз в N обменов, вылезает
 * на первых же итерациях и с конкретным номером.
 *
 * ## Что именно проверяем
 *
 * Что мост `asSink()`/`asSource()` доводит данные до сокета и обратно на
 * КАЖДОЙ итерации. Если библиотека теряет байты (а не тест ошибается),
 * здесь это видно как «итерация 7: сервер получил 0 из 34».
 */
class TlsBridgeStressTest {

    @Test
    fun repeated_bridge_roundtrips() {
        if (!isE2ESupported()) return

        val cert = TestCertificateGenerator.generateSelfSigned()
        val request = "GET /ping HTTP/1.0\r\nHost: test\r\n\r\n".encodeToByteArray()

        repeat(ITERATIONS) { iteration ->
            val server = loopbackServerBlocking()
            try {
                val serverWorker = startWorker("stress-server-$iteration") {
                    kotlinx.coroutines.runBlocking {
                        val sock = server.acceptBlocking()
                        sock.setTimeout(SOCKET_TIMEOUT_MS)
                        sock.use {
                            val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
                            val conn = sock.source().tlsServer(sock.sink(), ctx)
                            val source = conn.asSource().buffered()
                            val buf = ByteArray(request.size)
                            var total = 0
                            while (total < buf.size) {
                                val n = source.readAtMostTo(buf, total, buf.size - total)
                                require(n > 0) { "сервер получил EOF на $total из ${buf.size}" }
                                total += n
                            }
                            conn.write(buf, 0, total)
                            runCatching { conn.read(buf) }
                            conn.close()
                        }
                    }
                }

                var clientError: Throwable? = null
                var received: ByteArray? = null
                try {
                    received = kotlinx.coroutines.runBlocking {
                        val sock = loopbackConnectBlocking(port = server.port)
                        sock.setTimeout(SOCKET_TIMEOUT_MS)
                        sock.use {
                            val ctx = SSLContext.client(trustAll = true)
                            val conn = sock.source().tlsClient(
                                sock.sink(), ctx, serverName = "test", port = server.port,
                            )
                            val sink = conn.asSink().buffered()
                            sink.write(kotlinx.io.Buffer().also { it.write(request) }, request.size.toLong())
                            sink.flush()
                            val source = conn.asSource().buffered()
                            val resp = ByteArray(request.size)
                            var pos = 0
                            while (pos < resp.size) {
                                val n = source.readAtMostTo(resp, pos, resp.size - pos)
                                require(n > 0) { "клиент получил EOF на $pos из ${resp.size}" }
                                pos += n
                            }
                            conn.close()
                            resp
                        }
                    }
                } catch (e: Throwable) {
                    clientError = e
                }

                val serverError = serverWorker.await(WORKER_TIMEOUT_MS)
                if (clientError != null || serverError != null) {
                    throw AssertionError(
                        "итерация $iteration провалилась." +
                            "\n  клиент: " + (clientError?.let {
                                "${it::class.simpleName}: ${it.message}"
                            } ?: "успех") +
                            "\n  сервер: " + (serverError?.let { "${it::class.simpleName}: ${it.message}" } ?: "успех"),
                    )
                }
                assertContentEquals(request, received, "итерация $iteration: не тот ответ")
            } finally {
                server.close()
            }
        }
    }

    private companion object {
        const val ITERATIONS = 15
        const val SOCKET_TIMEOUT_MS = 10_000
        const val WORKER_TIMEOUT_MS = 20_000L
    }
}
