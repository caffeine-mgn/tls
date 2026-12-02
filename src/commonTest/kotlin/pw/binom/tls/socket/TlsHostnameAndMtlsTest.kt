package pw.binom.tls.socket

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.tls.testutil.TestCert
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/**
 * Проверки того, чего раньше в библиотеке **не было**:
 *  - сверка hostname с сертификатом (иначе валидный серт на чужой домен проходит);
 *  - mTLS: сервер требует клиентский сертификат, клиент его предъявляет.
 *
 * Тесты настоящие: TCP-пара через loopback, реальное TLS-рукопожатие, реальный
 * обмен байтами. Не «проверили, что настройка записалась», а «рукопожатие падает
 * или проходит в зависимости от сертификата» — только это имеет смысл.
 *
 * ⚠️ Дисциплина ресурсов. В первой версии этих тестов я создавал `CoroutineScope`
 * и не отменял его: корутины `accept`/`async` переживали тест, и при прогоне
 * всего файла подряд бинарь зависал на следующем тесте (а поодиночке всё
 * проходило). Поэтому здесь каждый тест идёт через [runScenario], который
 * гарантированно отменяет scope и закрывает сервер.
 */
class TlsHostnameAndMtlsTest {


    /**
     * Сертификат выписан на `CN=right.example`, а подключаемся к `wrong.example`.
     * Проверка hostname обязана отвергнуть такое рукопожатие.
     */
    @Test
    fun `hostname mismatch is rejected`() = runScenario { server, cert ->
        val clientError = runCatching {
            clientHandshake(
                port = server.port,
                serverName = "wrong.example",
                config = ClientTlsConfig(
                    // доверяем ровно этому серту — цепочка сойдётся,
                    // значит отказ возможен ТОЛЬКО из-за несовпадения имени
                    verifyHostname = true,
                    trustedCertificates = listOf(cert.certDer),
                ),
            )
        }.exceptionOrNull()

        assertTrue(
            clientError != null,
            "рукопожатие с чужим именем должно падать, а оно прошло — проверка hostname не работает",
        )
    }

    /**
     * То же соединение, но имя совпадает с сертификатом — обязано пройти.
     * Без этого теста «отказ» выше мог бы быть отказом по любой другой причине.
     */
    @Test
    fun `hostname match is accepted`() = runScenario { server, cert ->
        val result = runCatching {
            clientHandshake(
                port = server.port,
                serverName = "right.example",
                config = ClientTlsConfig(
                    verifyHostname = true,
                    trustedCertificates = listOf(cert.certDer),
                ),
            )
        }
        assertTrue(
            result.isSuccess,
            "рукопожатие с совпадающим именем обязано пройти, ошибка: ${result.exceptionOrNull()?.message}",
        )
        assertContentEquals("ok".encodeToByteArray(), result.getOrThrow())
    }

    /** `trustAll` отключает и проверку имени — иначе тесты на самоподписанных ломались бы. */
    @Test
    fun `trustAll skips hostname check`() = runScenario { server, _ ->
        val result = runCatching {
            clientHandshake(
                port = server.port,
                serverName = "totally.other.example",
                config = ClientTlsConfig(trustAll = true, verifyHostname = true),
            )
        }
        assertTrue(result.isSuccess, "trustAll обязан пропускать любое имя: ${result.exceptionOrNull()}")
    }

    /**
     * mTLS: сервер требует клиентский сертификат.
     *  - без сертификата — соединение обязано сломаться;
     *  - с сертификатом — пройти.
     */
    @Test
    fun `mtls requires client certificate`() = runBlocking {
        if (!isE2ESupported()) return@runBlocking
        val serverCert = TestCertificateGenerator.generateSelfSigned("CN=server.example")
        val clientCert = TestCertificateGenerator.generateSelfSigned("CN=client.example")

        // 1) Без клиентского сертификата — отказ.
        //
        // ⚠️ Проверять только клиента НЕЛЬЗЯ: в TLS 1.3 клиент успевает отправить
        // данные до того, как получит alert сервера, поэтому «клиент не упал» не
        // значит «сервер принял». Смотрим ОБЕ стороны.
        val (clientError, serverError) = runMtlsScenario(serverCert, clientCert, clientConfig = null)
        assertTrue(
            clientError != null || serverError != null,
            "сервер с requireClientCertificate обязан отвергнуть клиента без сертификата, " +
                "но обе стороны отработали без ошибки",
        )

        // 2) С клиентским сертификатом — проходит.
        val (okError, _) = runMtlsScenario(
            serverCert,
            clientCert,
            clientConfig = ClientTlsConfig(
                trustAll = true,
                clientCertificate = ClientCertificate(
                    certChainDer = listOf(clientCert.certDer),
                    privateKeyDer = clientCert.keyDer,
                ),
            ),
        )
        assertTrue(
            okError == null,
            "клиент с сертификатом обязан пройти mTLS, ошибка: ${okError?.message}",
        )
    }

    // ------------------------------------------------------------------ сценарии

    /** Один сервер + один клиент, оба в своих scope, оба закрываются гарантированно. */
    private fun runScenario(body: suspend (LoopbackServer, TestCert) -> Unit): Unit = runBlocking {
        if (!isE2ESupported()) return@runBlocking
        val cert = TestCertificateGenerator.generateSelfSigned("CN=right.example")
        val server = loopbackServer()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val serverJob = scope.async { runCatching { serveOnce(server, cert) } }
            body(server, cert)
            // сервер должен был обслужить ровно одно соединение
            withTimeout(10_000) { runCatching { serverJob.await() } }
        } finally {
            // ⚠️ Отменяем ДО закрытия сервера: иначе pending accept() остаётся
            // висеть и цепляет следующий тест.
            scope.cancel()
            server.close()
        }
        Unit
    }

    private fun runMtlsScenario(
        serverCert: TestCert,
        clientCert: TestCert,
        clientConfig: ClientTlsConfig?,
    ): Pair<Throwable?, Throwable?> = runBlocking {
        val server = loopbackServer()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val serverJob = scope.async {
                runCatching { serveOnceMtls(server, serverCert, clientCert) }
            }
            /*
             * ⚠️ Таймаут на КЛИЕНТА обязателен.
             *
             * В сценарии «сервер требует клиентский сертификат, клиент его не
             * дал» клиент в TLS 1.3 может не получить alert мгновенно и
             * повиснуть в conn.read() навсегда: у conn таймаутов нет по
             * контракту (блокирующий API). Без withTimeout весь jvmTest
             * висит до таймаута Gradle (3 минуты) — именно так CI и падал.
             */
            val clientError = runCatching {
                withTimeout(15_000) {
                    clientHandshake(
                        port = server.port,
                        serverName = "server.example",
                        config = clientConfig ?: ClientTlsConfig(trustAll = true),
                    )
                }
            }.exceptionOrNull()
            val serverError = withTimeout(10_000) { serverJob.await() }.exceptionOrNull()
            clientError to serverError
        } finally {
            scope.cancel()
            server.close()
        }
    }

    // ------------------------------------------------------------------ помощники

    /** Сервер: одно соединение, читает запрос, отвечает "ok". */
    private suspend fun serveOnce(server: LoopbackServer, cert: TestCert): ByteArray {
        val sock = server.accept()
        sock.use {
            val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
            val conn = sock.source().tlsServer(sock.sink(), ctx)
            val buf = ByteArray(64)
            val n = withTimeout(10_000) { conn.read(buf) }
            if (n > 0) conn.write("ok".encodeToByteArray())
            conn.close()
            return buf.copyOf(maxOf(n, 0))
        }
    }

    /** Сервер с обязательным клиентским сертификатом. */
    private suspend fun serveOnceMtls(
        server: LoopbackServer,
        serverCert: TestCert,
        clientCert: TestCert,
    ): ByteArray {
        val sock = server.accept()
        sock.use {
            val ctx = SSLContext.server(
                ServerTlsConfig(
                    certChainDer = listOf(serverCert.certDer),
                    privateKeyDer = serverCert.keyDer,
                    requireClientCertificate = true,
                    // доверяем именно этому клиентскому серту
                    trustedClientIssuers = listOf(clientCert.certDer),
                ),
            )
            val conn = sock.source().tlsServer(sock.sink(), ctx)
            val buf = ByteArray(64)
            val n = withTimeout(10_000) { conn.read(buf) }
            if (n > 0) conn.write("ok".encodeToByteArray())
            conn.close()
            return buf.copyOf(maxOf(n, 0))
        }
    }

    /**
     * Клиент: подключается, шлёт "ping", читает ответ.
     *
     * ⚠️ Здесь СОЗНАТЕЛЬНО нет собственного таймаута-стража. Первая версия
     * отменяла `async`-работу через `delay` и закрывала сокет — и в общем пуле
     * `Dispatchers.Default` это срабатывало на ЧУЖИХ тестах: guard одного теста
     * отменял работу другого, что давало «DeferredCoroutine was cancelled» и
     * падения там, где всё было в порядке.
     *
     * Ограничение по времени теперь одно на весь прогон — `timeout` у
     * задач Test в build.gradle.kts (3 минуты). Зависший тест падает с внятным
     * сообщением вместо бесконечного ожидания.
     */
    private suspend fun clientHandshake(
        port: Int,
        serverName: String,
        config: ClientTlsConfig,
    ): ByteArray {
        val sock = loopbackConnect(port = port)
        return try {
            val ctx = SSLContext.client(config)
            val conn = sock.source().tlsClient(sock.sink(), ctx, serverName = serverName, port = port)
            conn.write("ping".encodeToByteArray())
            val buf = ByteArray(16)
            val n = conn.read(buf)
            conn.close()
            buf.copyOf(maxOf(n, 0))
        } finally {
            sock.close()
        }
    }
}
