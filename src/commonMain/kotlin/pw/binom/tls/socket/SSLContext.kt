package pw.binom.tls.socket

/**
 * Holds the configuration needed to start a TLS session. Use the companion
 * factories — `client(...)` for the client side, `server(...)` for the server
 * side.
 *
 * The same [SSLContext] can produce many sessions (one per accepted
 * connection on a server, one per outgoing request on a client).
 *
 * Key/certificate material is passed in as DER bytes (PKCS#8 private key +
 * X.509 certificate chain). The library does **not** build certificates or
 * generate keys; use [dev.whyoleg.cryptography](https://github.com/whyoleg/cryptography-kotlin)
 * or another tool for that.
 */
expect class SSLContext {

    /**
     * Open a client session. The [serverName] is sent as SNI **and** is the name
     * verified against the certificate (unless hostname verification is off).
     */
    fun clientSession(serverName: String, port: Int = -1): SSLSession

    /** Open a server session. */
    fun serverSession(): SSLSession

    companion object {
        /**
         * Client-side [SSLContext]. If [trustAll] is true, peer certificates are
         * accepted without verification — **never use in production**. The default
         * uses the system trust store (JVM) or OpenSSL's default CA bundle
         * (`/etc/ssl/certs/ca-certificates.crt` etc. on Linux).
         *
         * ⚠️ Начиная с этой версии **включена проверка hostname**: сертификат,
         * выписанный на чужой домен, больше не принимается. Это исправление
         * дыры, при которой валидная цепочка от чужого имени считалась своей.
         */
        fun client(trustAll: Boolean = false): SSLContext

        /** Client context with full configuration (mTLS, ALPN, версия, hostname). */
        fun client(config: ClientTlsConfig): SSLContext

        /**
         * Server-side [SSLContext].
         *
         * @param certChainDer list of DER-encoded X.509 certificates, **leaf first**.
         * @param privateKeyDer DER-encoded private key (PKCS#8). Both RSA and EC are supported.
         */
        fun server(certChainDer: List<ByteArray>, privateKeyDer: ByteArray): SSLContext

        /** Server context with full configuration (mTLS обязательный/опциональный). */
        fun server(config: ServerTlsConfig): SSLContext
    }
}
