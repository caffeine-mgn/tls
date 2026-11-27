package pw.binom.tls.socket

/**
 * Material клиентского сертификата (mTLS).
 *
 * Нужен там, где сервер требует аутентификацию клиента: банковские и SIP-транки,
 * корпоративные API, взаимный TLS между сервисами. Без него рукопожатие падает
 * на стороне сервера — причём часто **молча**: сервер просто закрывает соединение
 * после `CertificateRequest`, и клиент видит `CLOSED` без объяснений.
 *
 * @param certChainDer цепочка DER-сертификатов, **лист первым**;
 * @param privateKeyDer приватный ключ в PKCS#8 (DER).
 */
data class ClientCertificate(
    val certChainDer: List<ByteArray>,
    val privateKeyDer: ByteArray,
) {
    init {
        require(certChainDer.isNotEmpty()) { "ClientCertificate: certChainDer не может быть пустым" }
        require(certChainDer.all { it.isNotEmpty() }) { "ClientCertificate: пустой сертификат в цепочке" }
        require(privateKeyDer.isNotEmpty()) { "ClientCertificate: пустой приватный ключ" }
    }

    override fun equals(other: Any?): Boolean =
        other is ClientCertificate &&
            certChainDer.size == other.certChainDer.size &&
            certChainDer.zip(other.certChainDer).all { (a, b) -> a.contentEquals(b) } &&
            privateKeyDer.contentEquals(other.privateKeyDer)

    override fun hashCode(): Int {
        var h = certChainDer.fold(1) { acc, c -> 31 * acc + c.contentHashCode() }
        h = 31 * h + privateKeyDer.contentHashCode()
        return h
    }
}

/**
 * Настройки клиентского TLS-контекста.
 *
 * @param trustAll принять любой сертификат сервера. Вместе с ним **отключается и
 *   проверка hostname** — иначе смысла в нём нет, а тесты против самоподписанных
 *   сертов ломались бы на несовпадении CN. Только для тестов и локальных стендов.
 * @param verifyHostname сверять имя из сертификата с тем, к кому подключаемся
 *   (`SSLParameters.endpointIdentificationAlgorithm` на JVM,
 *   `SSL_set1_host` + `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS` на нативе).
 *   **По умолчанию включено.** Выключать только осознанно: без этой проверки
 *   валидный сертификат на чужой домен принимается как родной, то есть защита
 *   от подмены сервера отсутствует.
 * @param clientCertificate сертификат для mTLS, `null` — не предъявлять.
 * @param minProtocolVersion минимальная версия TLS. По умолчанию TLS 1.2:
 *   ниже — уже небезопасно, а SIP-транки ниже и не требуют.
 * @param applicationProtocols ALPN-протоколы (например `listOf("sip/2.0")`).
 *   Пусто — ALPN не запрашивается.
 * @param trustedCertificates DER-сертификаты, которым доверяем **вместо** или
 *   **в дополнение** к системному хранилищу. Нужно для приватных CA: у SIP-
 *   оператора свой CA, которого в системе нет; у корпоративного сервиса — тоже.
 *   Пусто — только системное хранилище. Задать и это, и `trustAll` нельзя:
 *   `trustAll` отменяет смысл списка.
 */
data class ClientTlsConfig(
    val trustAll: Boolean = false,
    val verifyHostname: Boolean = true,
    val clientCertificate: ClientCertificate? = null,
    val minProtocolVersion: TlsVersion = TlsVersion.TLS_1_2,
    val applicationProtocols: List<String> = emptyList(),
    val trustedCertificates: List<ByteArray> = emptyList(),
) {
    init {
        require(!(trustAll && trustedCertificates.isNotEmpty())) {
            "ClientTlsConfig: trustAll и trustedCertificates одновременно бессмысленны"
        }
    }

    /** Эффективная проверка hostname: `trustAll` её отменяет по смыслу. */
    val effectiveVerifyHostname: Boolean
        get() = verifyHostname && !trustAll
}

/**
 * Настройки серверного TLS-контекста.
 *
 * @param requireClientCertificate требовать клиентский сертификат (mTLS). Это
 *   `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` на нативе и
 *   `setNeedClientAuth(true)` на JVM.
 * @param trustedClientIssuers DER-сертификаты CA, которым доверяем при проверке
 *   клиентских сертификатов. Пусто — системное хранилище доверия.
 */
data class ServerTlsConfig(
    val certChainDer: List<ByteArray>,
    val privateKeyDer: ByteArray,
    val requireClientCertificate: Boolean = false,
    val trustedClientIssuers: List<ByteArray> = emptyList(),
    val minProtocolVersion: TlsVersion = TlsVersion.TLS_1_2,
    val applicationProtocols: List<String> = emptyList(),
) {
    init {
        require(certChainDer.isNotEmpty()) { "ServerTlsConfig: certChainDer не может быть пустым" }
        require(privateKeyDer.isNotEmpty()) { "ServerTlsConfig: пустой приватный ключ" }
    }
}

/** Версии TLS, которые имеет смысл выставлять явно. */
enum class TlsVersion(val id: String) {
    TLS_1_2("TLSv1.2"),
    TLS_1_3("TLSv1.3"),
}
