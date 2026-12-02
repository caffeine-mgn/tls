package pw.binom.tls.socket

import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate as JdkCert
import javax.net.ssl.SSLContext as JdkSSLContext

actual class SSLContext internal constructor(
    private val jvmContext: JdkSSLContext,
    /**
     * Проверять ли hostname при рукопожатии. Хранится в контексте, потому что
     * `SSLEngine` создаётся позже, в [clientSession], а параметры ему нужны до
     * начала handshake.
     */
    private val verifyHostname: Boolean,
    /**
     * Имя, к которому подключаемся. Хранится здесь, потому что для явной
     * проверки после рукопожатия `SSLEngine.peerHost` использовать нельзя:
     * JSSE возвращает там пустую строку, если движок создан без хоста, а
     * `createSSLEngine(host, port)` в части JDK подставляет его нестабильно.
     */
    private val serverName: String? = null,
    /**
     * Держатель ожидаемого имени, разделяемый с [HostnameCheckingTrustManager].
     * Свой на каждый контекст.
     */
    private val hostnameHolder: java.util.concurrent.atomic.AtomicReference<String?>? = null,
    private val minProtocolVersion: TlsVersion,
    private val applicationProtocols: List<String>,
    /**
     * Требовать клиентский сертификат (mTLS на стороне сервера).
     *
     * ⚠️ TrustManager сам по себе НЕ требует сертификат: он лишь проверяет
     * предъявленный. Требование включается только `SSLEngine.needClientAuth`,
     * без него сервер молча принимает клиента без сертификата — и весь mTLS
     * превращается в декорацию.
     */
    private val requireClientAuth: Boolean = false,
) {

    actual fun clientSession(serverName: String, port: Int): SSLSession {
        val engine = if (serverName.isNotEmpty()) {
            jvmContext.createSSLEngine(serverName, if (port < 0) 0 else port)
        } else {
            jvmContext.createSSLEngine()
        }
        engine.useClientMode = true
        configureEngine(engine, serverName)
        if (verifyHostname) {
            hostnameHolder?.set(serverName)
        }
        /*
         * ⚠️ Явная проверка имени — не дублирование, а необходимость.
         *
         * `params.endpointIdentificationAlgorithm = "HTTPS"` работает только
         * тогда, когда сертификат НЕ является доверенным якорем в truststore:
         * JSSE считает цепочку проверенной и сверку имени пропускает. В тестах
         * (и в приватных CA) серт как раз лежит в truststore — значит проверка
         * имени там не выполнялась бы вообще, а тест «чужое имя отвергается»
         * проходил бы или падал по настроению.
         *
         * Поэтому сверяем сами, после того как рукопожатие состоялось.
         */
        return SSLSession(engine, expectedHostname = if (verifyHostname) serverName else null)
    }

    actual fun serverSession(): SSLSession {
        val engine = jvmContext.createSSLEngine()
        engine.useClientMode = false
        configureEngine(engine, serverName = null)
        return SSLSession(engine)
    }

    /**
     * Общие параметры для engine.
     *
     * ⚠️ `endpointIdentificationAlgorithm = "HTTPS"` — это и есть проверка
     * hostname на JVM. Без него `SSLEngine` сверяет только цепочку до CA и
     * **не смотрит на имя**: сертификат на `evil.example`, подписанный настоящим
     * CA, пройдёт как родной. Значение "HTTPS" здесь не про HTTP — это имя
     * стандартного алгоритма сверки (RFC 2818), применимого к любому TLS.
     */
    private fun configureEngine(engine: SSLEngine, serverName: String?) {
        val params = engine.sslParameters
        params.setProtocols(protocolsFor(minProtocolVersion))
        if (applicationProtocols.isNotEmpty()) {
            try {
                params.applicationProtocols = applicationProtocols.toTypedArray()
            } catch (_: Throwable) {
                // очень старый JDK без ALPN — не повод падать
            }
        }
        if (verifyHostname && serverName != null && serverName.isNotEmpty()) {
            params.endpointIdentificationAlgorithm = "HTTPS"
        }
        // ⚠️ needClientAuth ставится на САМИ параметры, а не на engine:
        // присваивание `engine.sslParameters = params` перезаписывает режим
        // клиентской аутентификации, и выставленный ранее `engine.needClientAuth`
        // молча теряется — сервер перестаёт требовать сертификат, а mTLS
        // превращается в декорацию. Именно на этом падал тест «без сертификата
        // должен быть отказ».
        if (requireClientAuth) {
            params.needClientAuth = true
        }
        engine.sslParameters = params
    }

    private fun protocolsFor(min: TlsVersion): Array<String> = when (min) {
        TlsVersion.TLS_1_2 -> arrayOf("TLSv1.2", "TLSv1.3")
        TlsVersion.TLS_1_3 -> arrayOf("TLSv1.3")
    }

    actual companion object {

        actual fun client(trustAll: Boolean): SSLContext =
            client(ClientTlsConfig(trustAll = trustAll))

        actual fun client(config: ClientTlsConfig): SSLContext {
            val ctx = JdkSSLContext.getInstance("TLS")
            val trustManagers: Array<TrustManager>? = when {
                config.trustAll -> arrayOf(TrustAllManager)
                config.trustedCertificates.isNotEmpty() -> {
                    // Приватный CA: собираем KeyStore из переданных DER. Именно это
                    // позволяет проверять hostname против самоподписанного серта —
                    // с trustAll проверка имени отключена, и тест на несовпадение
                    // имён был бы бессмысленным.
                    val ks = KeyStore.getInstance(KeyStore.getDefaultType())
                    ks.load(null, null)
                    config.trustedCertificates.forEachIndexed { i, der ->
                        val cert = CertificateFactory
                            .getInstance("X.509")
                            .generateCertificate(der.inputStream()) as JdkCert
                        ks.setCertificateEntry("trusted-$i", cert)
                    }
                    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    tmf.init(ks)
                    tmf.trustManagers
                }
                else -> null
            }
            val keyManagers: Array<KeyManager>? = config.clientCertificate
                ?.let { keyManagersFor(it).keyManagers }
            /*
             * ⚠️ Сверка имени — в TrustManager, а не «когда-нибудь потом».
             *
             * JSSE с `endpointIdentificationAlgorithm = "HTTPS"` НЕ сверяет
             * имя, если сертификат уже доверен как якорь в truststore —
             * типичный случай приватного CA и тестов. Проверка, повешенная
             * на `peerCertificates` после рукопожатия, тоже оказалась
             * нестабильной: под нехваткой потоков её момент не наступал, и
             * рукопожатие с чужим именем молча считалось успешным (fail-open
             * в проверке безопасности).
             *
             * TrustManager же вызывается JSSE ВСЕГДА и ровно один раз на
             * цепочку — до того, как рукопожатие завершится.
             */
            /*
             * ⚠️ Держатель имени — СВОЙ на каждый контекст, не общий.
             *
             * Общий (в companion) затирался между контекстами: два клиента с
             * разными именами перебивали друг другу ожидание, а в тестах
             * `trustAll` обнулял его для соседнего сценария. Отсюда «проверка
             * то работает, то нет» и падающий `hostname match is accepted`.
             */
            val hostnameHolder = java.util.concurrent.atomic
                .AtomicReference<String?>(null)
            val effectiveTrust = if (config.effectiveVerifyHostname && trustManagers != null) {
                trustManagers.map { HostnameCheckingTrustManager(it, hostnameHolder) }.toTypedArray()
            } else {
                trustManagers
            }
            ctx.init(keyManagers, effectiveTrust, null)
            return SSLContext(
                jvmContext = ctx,
                verifyHostname = config.effectiveVerifyHostname,
                hostnameHolder = hostnameHolder,
                minProtocolVersion = config.minProtocolVersion,
                applicationProtocols = config.applicationProtocols,
            )
        }

        actual fun server(certChainDer: List<ByteArray>, privateKeyDer: ByteArray): SSLContext =
            server(ServerTlsConfig(certChainDer, privateKeyDer))

        actual fun server(config: ServerTlsConfig): SSLContext {
            val certs = config.certChainDer.map { der ->
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(der.inputStream()) as JdkCert
            }
            val key = decodePrivateKey(config.privateKeyDer)
            val kmf = keyManagersFor(certs, key)

            // mTLS: доверять клиентским сертификатам. Пустой список — системное
            // хранилище (для тестов против самоподписанного клиента передаётся его DER).
            val trustManagers: Array<TrustManager>? = when {
                !config.requireClientCertificate -> null
                config.trustedClientIssuers.isEmpty() -> {
                    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    tmf.init(null as KeyStore?)
                    tmf.trustManagers
                }
                else -> {
                    val ks = KeyStore.getInstance(KeyStore.getDefaultType())
                    ks.load(null, null)
                    config.trustedClientIssuers.forEachIndexed { i, der ->
                        val cert = CertificateFactory
                            .getInstance("X.509")
                            .generateCertificate(der.inputStream()) as JdkCert
                        ks.setCertificateEntry("client-ca-$i", cert)
                    }
                    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    tmf.init(ks)
                    tmf.trustManagers
                }
            }

            val ctx = JdkSSLContext.getInstance("TLS")
            ctx.init(kmf.keyManagers, trustManagers, null)
            return SSLContext(
                jvmContext = ctx,
                verifyHostname = false,
                minProtocolVersion = config.minProtocolVersion,
                applicationProtocols = config.applicationProtocols,
                requireClientAuth = config.requireClientCertificate,
            )
        }

        private fun keyManagersFor(cert: ClientCertificate): KeyManagerFactory {
            val certs = cert.certChainDer.map { der ->
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(der.inputStream()) as JdkCert
            }
            return keyManagersFor(certs, decodePrivateKey(cert.privateKeyDer))
        }

        private fun keyManagersFor(certs: List<JdkCert>, key: PrivateKey): KeyManagerFactory {
            val ks = KeyStore.getInstance(KeyStore.getDefaultType())
            ks.load(null, null)
            ks.setKeyEntry("alias", key, null, certs.toTypedArray())
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, null)
            return kmf
        }
    }
}

private fun decodePrivateKey(der: ByteArray): PrivateKey {
    val spec = java.security.spec.PKCS8EncodedKeySpec(der)
    val algorithms = listOf("RSA", "EC", "DSA", "Ed25519", "Ed448")
    var lastError: Throwable? = null
    for (algo in algorithms) {
        try {
            return KeyFactory.getInstance(algo).generatePrivate(spec)
        } catch (t: Throwable) {
            lastError = t
        }
    }
    throw IllegalArgumentException("Cannot decode private key: tried $algorithms", lastError)
}

private object TrustAllManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out JdkCert>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<out JdkCert>?, authType: String?) {}
    override fun getAcceptedIssuers(): Array<JdkCert> = emptyArray()
}

/**
 * TrustManager, который вдобавок сверяет имя из сертификата с ожидаемым.
 *
 * Зачем отдельный класс: JSSE пропускает проверку имени, когда сертификат
 * является доверенным якорем в truststore (приватный CA, тесты). Внутренняя
 * сверка `endpointIdentificationAlgorithm = "HTTPS"` в этом случае не
 * выполняется, и рукопожатие с ЧУЖИМ именем проходит как успешное — это
 * fail-open в проверке безопасности, то есть худший из возможных исходов.
 *
 * TrustManager вызывается всегда и ровно один раз на цепочку, поэтому
 * проверка здесь детерминирована.
 */
private class HostnameCheckingTrustManager(
    private val delegate: TrustManager,
    private val expectedHostname: java.util.concurrent.atomic.AtomicReference<String?>,
) : javax.net.ssl.X509TrustManager {

    override fun checkClientTrusted(chain: Array<out JdkCert>?, authType: String?) {
        (delegate as? javax.net.ssl.X509TrustManager)?.checkClientTrusted(chain, authType)
            ?: throw java.security.cert.CertificateException("неподдерживаемый TrustManager")
    }

    override fun checkServerTrusted(chain: Array<out JdkCert>?, authType: String?) {
        (delegate as? javax.net.ssl.X509TrustManager)?.checkServerTrusted(chain, authType)
            ?: throw java.security.cert.CertificateException("неподдерживаемый TrustManager")

        /*
         * Имя не задано — это ошибка конфигурации, а НЕ повод пропустить.
         *
         * Раньше здесь стоял `return`: при `expected == null` проверка молча
         * отключалась, и рукопожатие с чужим именем проходило как успешное
         * (fail-open). Именно это давало флак «mismatch иногда PASSED».
         */
        val expected = expectedHostname.get() ?: throw java.security.cert.CertificateException(
            "проверка имени включена, но ожидаемое имя не задано",
        )
        val leaf = chain?.firstOrNull() ?: throw java.security.cert.CertificateException(
            "цепочка сертификатов пуста",
        )
        if (!hostnameMatches(expected, leaf)) {
            throw java.security.cert.CertificateException(
                "сертификат выписан не на '$expected' — проверка имени не пройдена",
            )
        }
    }

    override fun getAcceptedIssuers(): Array<JdkCert> =
        (delegate as? javax.net.ssl.X509TrustManager)?.acceptedIssuers ?: emptyArray()

    /** RFC 6125: SAN dNSName в приоритете, CN — только если SAN отсутствует. */
    private fun hostnameMatches(expected: String, cert: JdkCert): Boolean {
        val names = mutableListOf<String>()
        runCatching {
            cert.subjectAlternativeNames?.forEach { entry ->
                if (entry.size >= 2 && (entry[0] == 2 || entry[0] == 7)) {
                    (entry[1] as? String)?.let { names += it }
                }
            }
        }
        if (names.isEmpty()) {
            runCatching {
                cert.subjectX500Principal.name
                    .split(",")
                    .firstOrNull { it.trim().startsWith("CN=") }
                    ?.substringAfter("CN=")
                    ?.let { names += it.trim() }
            }
        }
        return names.any { matchesPattern(expected, it) }
    }

    /** Совпадение с учётом одного левого wildcard-сегмента. */
    private fun matchesPattern(host: String, pattern: String): Boolean {
        val h = host.lowercase()
        val p = pattern.lowercase()
        if (p == h) return true
        if (!p.startsWith("*.")) return false
        val suffix = p.substring(1)
        if (!h.endsWith(suffix)) return false
        val prefix = h.dropLast(suffix.length)
        return prefix.isNotEmpty() && !prefix.contains('.')
    }
}
