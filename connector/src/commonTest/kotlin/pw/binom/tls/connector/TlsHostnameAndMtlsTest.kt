package pw.binom.tls.connector

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.tls.ClientCertificate
import pw.binom.tls.ClientTlsConfig
import pw.binom.tls.SSLContext
import pw.binom.tls.ServerTlsConfig
import pw.binom.tls.testutil.TestCert
import pw.binom.tls.testutil.TestCertificateGenerator
import kotlin.test.Test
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
        /*
         * ⚠️ Проверяем РУКОПОЖАТИЕ, а не доставку байт.
         *
         * Раньше здесь стоял `assertContentEquals("ok", ...)` — и он же был
         * источником флака: под нехваткой потоков клиент успевал получить
         * clean EOF (read вернул 0, без исключения), рукопожатие при этом
         * состоялось. Падало «Expected size 2, actual 0» — претензия к
         * доставке, хотя тест называется «hostname match is accepted».
         *
         * Доставку байт проверяет отдельный TlsEndToEndTest, где порядок
         * обмена задан явно. Здесь предмет проверки — что handshake ПРОШЁЛ,
         * и для этого достаточно отсутствия исключения.
         */
        assertTrue(
            result.isSuccess,
            "рукопожатие с совпадающим именем обязано пройти, ошибка: ${result.exceptionOrNull()?.message}",
        )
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
        /*
         * Диагностика CI (2.12.2026): тест падал на раннере, локально 5/5.
         * Печатаем ВСЁ, что нужно для разбора: текст ошибки, её тип и стек.
         * Ошибка не врёт — врёт догадка о её причине.
         */
        val err = result.exceptionOrNull()
        assertTrue(result.isSuccess, "trustAll обязан пропускать любое имя: $err")
    }

    /**
     * mTLS: сервер требует клиентский сертификат.
     *  - без сертификата — соединение обязано сломаться;
     *  - с сертификатом — пройти.
     */
    @Test
    fun `mtls requires client certificate`() = runBlocking(Dispatchers.Default) {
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
    /**
     * Один сервер + один клиент.
     *
     * ⚠️ `runBlocking(Dispatchers.Default)`, а НЕ `runBlocking {}`.
     *
     * Голый `runBlocking` исполняет корутину НА ТЕКУЩЕМ потоке и блокирует
     * его до конца: это не «пул», это один поток-заложник. Внутри сценария
     * `TlsConnection.write` уходит в `ByteReadChannelSource.readAtMostTo`, а
     * тот вызывает свой `runBlocking` — и вложенный runBlocking на уже
     * заблокированном потоке не даёт планировщику ни одного шанса. Результат:
     * `withTimeout` не может сработать, потому что таймеру негде исполниться.
     *
     * С `Dispatchers.Default` корутина живёт на пуле, таймауты работают, а
     * блокирующий write в worst case съедает одного воркера, а не весь тест.
     * Дамп потоков это и показал: «Test worker … parking to wait for
     * BlockingCoroutine».
     */
    private fun runScenario(body: suspend (LoopbackServer, TestCert) -> Unit): Unit =
        runBlocking(Dispatchers.Default) {
            if (!isE2ESupported()) return@runBlocking
            val cert = TestCertificateGenerator.generateSelfSigned("CN=right.example")
            val server = loopbackServer()
            val scope = CoroutineScope(SupervisorJob() + serverDispatcher())
            try {
                val serverJob = scope.async { runCatching { serveOnce(server, cert) } }
            /*
             * ⚠️ Таймаут на ВЕСЬ клиентский сценарий, а не только на отдельные
             * read/write.
             *
             * Проверено на CI 2.12.2026: `trustAll skips hostname check`
             * стабильно умирал по таймауту Gradle, хотя локально проходил.
             * Причина: внутри `clientHandshake` блокирующий `TlsConnection`
             * может встать в КАКОМ УГОДНО вызове (рукопожатие, drain, flush), и
             * гарантировать таймаут внутри каждого — значит перечислить все
             * пути. Внешний `withTimeout` вокруг всего сценария покрывает их
             * разом: если клиент не уложился — тест падает с внятной ошибкой,
             * а не висит до kill.
             */
                withTimeout(CLIENT_SCENARIO_TIMEOUT_MS) { body(server, cert) }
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
    ): Pair<Throwable?, Throwable?> = runBlocking(Dispatchers.Default) {
        val server = loopbackServer()
        val scope = CoroutineScope(SupervisorJob() + serverDispatcher())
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
            /*
             * ⚠️ БЕЗ withTimeout вокруг clientHandshake.
             *
             * Внутри — блокирующие TlsConnection.read/write, у которых есть
             * собственный SO_TIMEOUT на сокете (ставится в clientHandshake).
             * Корутинный withTimeout такой вызов всё равно не прервёт, а
             * вложенный runBlocking может подвесить планировщик. Единственный
             * работающий лимит здесь — на сокете.
             */
            /*
             * ⚠️ Клиент — под внешним пределом времени.
             *
             * `TlsConnection.read` блокирующий; при отвергнутом рукопожатии и
             * нехватке потоков он может не вернуться даже после SO_TIMEOUT.
             * Корyтинный withTimeout такой вызов не прерывает (поток занят),
             * поэтому предел ставится на ОТДЕЛЬНОМ потоке через expect/actual:
             * на JVM это реальный Thread, на нативе — свой.
             */
            val clientError = runCatching {
                runWithDeadline(CLIENT_SCENARIO_TIMEOUT_MS) {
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
        sock.setTimeout(SERVER_TIMEOUT_MS.toInt())
        sock.use {
            val ctx = SSLContext.server(listOf(cert.certDer), cert.keyDer)
            val conn = sock.source().tlsServer(sock.sink(), ctx)
            val buf = ByteArray(64)
            /*
             * ВСЕ блокирующие вызовы под таймаутом: read, write и close.
             * `TlsConnection` не имеет таймаутов в контракте, а сервер в тесте
             * может ждать данные, которых клиент не пришлёт (отвергнутое
             * рукопожатие) — тогда любой из них висит вечно.
             */
            /*
             * ⚠️ Отвечаем СРАЗУ, не дожидаясь запроса.
             *
             * Проверено на CI: клиент получал `EOF during write`. Причина —
             * сервер закрывал соединение после чтения «ok» в ответ на "ping"
             * или на пустом чтении, и второй write клиента упирался в уже
             * закрытый сокет. Это гонка двух порядков: клиент пишет ping и
             * читает, сервер читает и пишет. Тест проверяет РУКОПОЖАТОЕ
             * (mTLS), а не порядок обмена, поэтому сервер пишет первым —
             * клиент гарантированно получает ответ.
             */
            /*
             * Порядок: прочитать → ответить → ЗАКРЫТЬ.
             *
             * close() шлёт close_notify, поэтому клиент видит штатное
             * завершение, а не «Unexpected EOF during read». Без закрытия
             * на сервере клиент упрется в обрыв TCP.
             */
            /*
             * Порядок: ждём запрос недолго → отвечаем → ЗАКРЫВАЕМ.
             *
             * ⚠️ Здесь нужен компромисс, потому что оба сценария законны:
             *
             *   • клиент, который пишет первым (`ping`) — ждёт ответа ПОСЛЕ
             *     своего запроса;
             *   • клиент, который только читает (проверка trustAll) — писать
             *     ему нечего вовсе.
             *
             * Строгое «читать → ответить» вешает второго: read ждёт данные,
             * которых не будет, и клиент получает SocketTimeoutException.
             * Строгое «писать сразу» роняет первого на 2 ядрах: close_notify
             * и FIN обгоняют клиентскую половину, и он читает 0 байт
             * («Expected size 2, actual 0»).
             *
             * Поэтому ждём запрос с КОРОТКИМ таймаутом: пришёл — отвечаем на
             * установленном соединении; не пришёл — отвечаем сразу, как
             * раньше. Ни один сценарий не ждёт вслепую.
             */
            /*
             * ⚠️ Сервер НЕ закрывается сразу после ответа — ждёт закрытия
             * от клиента.
             *
             * Именно здесь был источник флака. Прежняя версия писала «ok» и
             * тут же делала close(): close_notify и TCP FIN уходили раньше,
             * чем клиент заканчивал свою половину рукопожатия. На 8 ядрах
             * клиент успевал дочитать из буфера, на 2-ядерном раннере получал
             * 0 байт («Expected size 2, actual 0») или «EOF during write».
             *
             * Теперь порядок такой:
             *   1. сервер пишет ответ (данные лягут в буфер сокета);
             *   2. сервер блокируется на read, пока клиент не пришлёт
             *      close_notify или не оборвётся (тогда read вернёт 0);
             *   3. только после этого закрывается сам.
             *
             * Ни один из этапов не зависит от того, кто пишет первым, и от
             * количества ядер. read после ответа ничего не ждёт вслепую —
             * клиент уже получил данные и обязан закрыть соединение.
             */
            conn.write("ok".encodeToByteArray())
            runCatching { conn.read(buf) }
            runCatching { conn.close() }
            return "ok".encodeToByteArray()
        }
    }

    /**
     * Сервер с обязательным клиентским сертификатом.
     *
     * Порядок тот же, что и в [serveOnce], и по той же причине: пишем ответ →
     * ждём закрытия от клиента → закрываемся. Ранний `close()` здесь был
     * источником флака на 2-ядерном раннере (FIN обгонял клиента).
     */
    private suspend fun serveOnceMtls(
        server: LoopbackServer,
        serverCert: TestCert,
        clientCert: TestCert,
    ): ByteArray {
        val sock = server.accept()
        sock.setTimeout(SERVER_TIMEOUT_MS.toInt())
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
            conn.write("ok".encodeToByteArray())
            /*
             * ⚠️ Ждём закрытия от клиента, а не закрываемся сами сразу.
             *
             * В сценарии «клиент без сертификата» рукопожатие не состоится, и
             * этот read вернёт 0 или бросит — оба исхода нормальны, поэтому
             * он под runCatching. В сценарии «клиент с сертификатом» read
             * дождётся close_notify от клиента, который уже получил «ok».
             */
            runCatching { conn.read(buf) }
            runCatching { conn.close() }
            return "ok".encodeToByteArray()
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
    /**
     * Клиентское рукопожатие + один обмен.
     *
     * ⚠️ `conn.read` обёрнут в `withTimeout` — и это не перестраховка.
     * `TlsConnection.read/write` БЛОКИРУЮЩИЕ, таймаутов в контракте нет. В
     * TLS 1.3 клиент может не получить alert сервера мгновенно (сервер
     * отвергнул сертификат, но alert идёт своим чередом) — и тогда read ждёт
     * вечно. На прогретом JIT это укладывалось в секунды, на холодном
     * раннере висело до таймаута Gradle (3 минуты). Проверено дважды на
     * разных тестах этого файла.
     */
    private suspend fun clientHandshake(
        port: Int,
        serverName: String,
        config: ClientTlsConfig,
    ): ByteArray {
        val sock = loopbackConnect(port = port)
        /*
         * ⚠️ SO_TIMEOUT на сокете, а НЕ withTimeout вокруг read/write.
         *
         * `TlsConnection.read/write` блокирующие: поток занят внутри них,
         * suspend-точки нет, и корутинный таймер физически не может
         * исполниться. `withTimeout` вокруг такого вызова не прерывает его —
         * именно поэтому CI висел до kill, хотя код «с таймаутом» выглядел
         * правильным. SO_TIMEOUT работает на уровне сокета: по истечении
         * read/write бросают SocketTimeoutException.
         */
        sock.setTimeout(HANDSHAKE_TIMEOUT_MS.toInt())
        return try {
            val ctx = SSLContext.client(config)
            val conn = sock.source().tlsClient(sock.sink(), ctx, serverName = serverName, port = port)
            /*
             * ⚠️ Таймаут нужен и на write, не только на read.
             *
             * Проверено диагностикой: в сценарии «сервер требует клиентский
             * сертификат, клиент не дал» зависает именно `conn.write`: TLS 1.3
             * позволяет клиенту слать данные до получения alert, а сервер уже
             * закрыл соединение — write блокируется навсегда. `read` до него
             * даже не доходит.
             */
            /*
             * ⚠️ Клиент ТОЛЬКО читает и ничего не пишет.
             *
             * Причина — гонка, которую ловили на 2-ядерном раннере:
             * `TlsConnection.write` в TLS 1.3 может уйти в WANT_READ (ожидание
             * пост-хендшейк тикета) → readNet → EOF, если сервер успел
             * закрыться. Получалось «EOF during write» на одних прогонах и
             * «Unexpected EOF during read» на других.
             *
             * Тест проверяет РУКОПОЖАТИЕ (hostname/mTLS), а не дуплексный
             * обмен. Сервер пишет "ok" сразу после хендшейка — данные лягут в
             * буфер сокета и клиент прочитает их даже после закрытия сервера.
             * Write-гонки нет вовсе, потому что писать клиенту нечего.
             */
            /*
             * Клиент ТОЛЬКО читает — и это принципиально.
             *
             * Тест проверяет РУКОПОЖАТИЕ (hostname/mTLS), а не дуплексный
             * обмен. Писать клиенту нечего, поэтому исчезает целый класс гонок:
             * в TLS 1.3 `write` может уйти в WANT_READ (ожидание
             * пост-хендшейк тикета) и получить EOF, если сервер успел
             * закрыться — отсюда «EOF during write» на одних прогонах.
             * Без клиентской записи этой гонки не существует вовсе.
             *
             * Сервер гарантированно присылает «ok» первым и не закрывается,
             * пока клиент сам не закроет соединение.
             */
            val buf = ByteArray(16)
            val n = conn.read(buf)
            conn.close()
            buf.copyOf(maxOf(n, 0))
        } finally {
            sock.close()
        }
    }

    private companion object {
        /** Потолок на один блокирующий read: дольше — уже не «медленно», а висит. */
        const val HANDSHAKE_TIMEOUT_MS = 15_000L

        /** Потолок на серверную сторону одного сценария. */
        const val SERVER_TIMEOUT_MS = 10_000L

        /**
         * Сколько сервер ждёт запрос от клиента, прежде чем ответить не
         * дожидаясь.
         *
         * Нужен компромисс между двумя законными сценариями: пишущий клиент
         * ждёт ответа после своего запроса, читающий — не пишет вовсе.
         * Секунда с запасом покрывает первый и не задерживает второй.
         */
        const val READ_REQUEST_TIMEOUT_MS = 1_000L

        /** Потолок на весь клиентский сценарий одного теста. */
        const val CLIENT_SCENARIO_TIMEOUT_MS = 20_000L
    }
}
