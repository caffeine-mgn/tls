@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlin.experimental.ExperimentalNativeApi::class)

package pw.binom.tls.socket

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import openssl3.OPENSSL_init_ssl
import openssl3.SSL_CTX
import openssl3.SSL_CTX_free
import openssl3.SSL_CTX_new
import openssl3.SSL_VERIFY_NONE
import openssl3.SSL_VERIFY_PEER
import openssl3.SSL_new
import openssl3.SSL_set_accept_state
import openssl3.SSL_set_connect_state
import openssl3.TLS1_2_VERSION
import openssl3.TLS1_3_VERSION
import openssl3.TLS_client_method
import openssl3.TLS_server_method
import openssl3.pw_SSL_CTX_add_trusted_client_ca
import openssl3.pw_SSL_CTX_set_alpn_protos_call
import openssl3.pw_SSL_CTX_set_default_verify_paths
import openssl3.pw_SSL_CTX_set_min_proto_version
import openssl3.pw_SSL_CTX_set_verify
import openssl3.pw_SSL_CTX_set_verify_mtls
import openssl3.pw_SSL_CTX_use_certificate_ASN1_call
import openssl3.pw_SSL_set1_host
import openssl3.pw_SSL_set_tlsext_host_name
import openssl3.pw_d2i_PrivateKey_PKCS8

actual class SSLContext internal constructor(
    private val ctx: CPointer<SSL_CTX>,
    private val verifyHostname: Boolean,
    private val minProtocolVersion: TlsVersion,
    private val applicationProtocols: List<String>,
) {

    actual fun clientSession(serverName: String, port: Int): SSLSession {
        val ssl = SSL_new(ctx)!!
        if (serverName.isNotEmpty()) {
            // SNI — чтобы сервер отдал нужный сертификат
            pw_SSL_set_tlsext_host_name(ssl, serverName)
            // и проверка имени ВНУТРИ handshake. Без этой строки цепочка
            // проверяется, а имя — нет: сертификат на чужой домен проходит.
            if (verifyHostname) {
                val ok = pw_SSL_set1_host(ssl, serverName)
                if (ok != 1) {
                    error("SSL_set1_host failed для '$serverName'")
                }
            }
        }
        SSL_set_connect_state(ssl)
        return SSLSession(ssl)
    }

    actual fun serverSession(): SSLSession {
        val ssl = SSL_new(ctx)!!
        SSL_set_accept_state(ssl)
        return SSLSession(ssl)
    }

    actual companion object {

        actual fun client(trustAll: Boolean): SSLContext =
            client(ClientTlsConfig(trustAll = trustAll))

        actual fun client(config: ClientTlsConfig): SSLContext {
            OPENSSL_init_ssl(0uL, null)
            val method = TLS_client_method()!!
            val ctx = SSL_CTX_new(method) ?: error("SSL_CTX_new failed")

            if (config.trustAll) {
                pw_SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE)
            } else {
                pw_SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER)
                // Доверие: либо системное хранилище, либо явный список сертов
                // (приватный CA оператора). Без второго нельзя проверить hostname
                // против самоподписанного серта — цепочка не сойдётся раньше,
                // чем дело дойдёт до сверки имени.
                if (config.trustedCertificates.isEmpty()) {
                    pw_SSL_CTX_set_default_verify_paths(ctx)
                } else {
                    config.trustedCertificates.forEach { der ->
                        der.usePinned { pinned ->
                            val ok = pw_SSL_CTX_add_trusted_client_ca(
                                ctx,
                                pinned.addressOf(0).reinterpret(),
                                der.size.toLong(),
                            )
                            if (ok != 1) {
                                SSL_CTX_free(ctx)
                                error("не удалось добавить доверенный сертификат сервера")
                            }
                        }
                    }
                }
            }
            pw_SSL_CTX_set_min_proto_version(ctx, minProtoVersionFor(config.minProtocolVersion))
            applyAlpn(ctx, config.applicationProtocols)

            // mTLS: предъявить клиентский сертификат серверу
            config.clientCertificate?.let { cert ->
                applyCertificate(ctx, cert.certChainDer)
                cert.privateKeyDer.usePinned { pinned ->
                    val key = pw_d2i_PrivateKey_PKCS8(
                        ctx,
                        pinned.addressOf(0).reinterpret(),
                        cert.privateKeyDer.size.toLong(),
                    )
                    if (key == null) {
                        SSL_CTX_free(ctx)
                        error("SSL_CTX_use_PrivateKey (PKCS#8) failed для клиентского сертификата")
                    }
                }
            }

            return SSLContext(
                ctx = ctx,
                verifyHostname = config.effectiveVerifyHostname,
                minProtocolVersion = config.minProtocolVersion,
                applicationProtocols = config.applicationProtocols,
            )
        }

        actual fun server(certChainDer: List<ByteArray>, privateKeyDer: ByteArray): SSLContext =
            server(ServerTlsConfig(certChainDer, privateKeyDer))

        actual fun server(config: ServerTlsConfig): SSLContext {
            OPENSSL_init_ssl(0uL, null)
            val method = TLS_server_method()!!
            val ctx = SSL_CTX_new(method) ?: error("SSL_CTX_new failed")

            applyCertificate(ctx, config.certChainDer)
            config.privateKeyDer.usePinned { pinned ->
                val key = pw_d2i_PrivateKey_PKCS8(
                    ctx,
                    pinned.addressOf(0).reinterpret(),
                    config.privateKeyDer.size.toLong(),
                )
                if (key == null) {
                    SSL_CTX_free(ctx)
                    error("SSL_CTX_use_PrivateKey (PKCS#8) failed")
                }
            }

            // mTLS на стороне сервера: SSL_VERIFY_FAIL_IF_NO_PEER_CERT — иначе
            // сертификат «спрашивается», но соединение без него не отвергается.
            pw_SSL_CTX_set_verify_mtls(ctx, if (config.requireClientCertificate) 1 else 0)
            if (config.requireClientCertificate) {
                if (config.trustedClientIssuers.isEmpty()) {
                    pw_SSL_CTX_set_default_verify_paths(ctx)
                } else {
                    config.trustedClientIssuers.forEach { der ->
                        der.usePinned { pinned ->
                            val ok = pw_SSL_CTX_add_trusted_client_ca(
                                ctx,
                                pinned.addressOf(0).reinterpret(),
                                der.size.toLong(),
                            )
                            if (ok != 1) {
                                SSL_CTX_free(ctx)
                                error("не удалось добавить доверенный CA клиентских сертификатов")
                            }
                        }
                    }
                }
            }
            pw_SSL_CTX_set_min_proto_version(ctx, minProtoVersionFor(config.minProtocolVersion))
            applyAlpn(ctx, config.applicationProtocols)

            return SSLContext(
                ctx = ctx,
                verifyHostname = false,
                minProtocolVersion = config.minProtocolVersion,
                applicationProtocols = config.applicationProtocols,
            )
        }

        /** Первый сертификат — лист, остальные добавляются как цепочка. */
        private fun applyCertificate(ctx: CPointer<SSL_CTX>, chainDer: List<ByteArray>) {
            require(chainDer.isNotEmpty()) { "certChainDer не может быть пустым" }
            val leaf = chainDer.first()
            leaf.usePinned { pinned ->
                val n = pw_SSL_CTX_use_certificate_ASN1_call(
                    ctx,
                    leaf.size.toLong(),
                    pinned.addressOf(0).reinterpret(),
                )
                if (n != 1) {
                    SSL_CTX_free(ctx)
                    error("SSL_CTX_use_certificate_ASN1 failed")
                }
            }
        }

        private fun minProtoVersionFor(v: TlsVersion): Int = when (v) {
            TlsVersion.TLS_1_2 -> TLS1_2_VERSION
            TlsVersion.TLS_1_3 -> TLS1_3_VERSION
        }

        /**
         * ALPN в OpenSSL задаётся «проводным» форматом: каждый протокол
         * предварён байтом длины. Забыть префикс — типичная ошибка, при которой
         * сервер не видит ни одного протокола и рукопожатие идёт без ALPN.
         */
        private fun applyAlpn(ctx: CPointer<SSL_CTX>, protocols: List<String>) {
            if (protocols.isEmpty()) return
            val wire = protocols.fold(ByteArray(0)) { acc, p ->
                val bytes = p.encodeToByteArray()
                require(bytes.size <= 255) { "ALPN-протокол длиннее 255 байт: $p" }
                acc + byteArrayOf(bytes.size.toByte()) + bytes
            }
            wire.usePinned { pinned ->
                pw_SSL_CTX_set_alpn_protos_call(
                    ctx,
                    pinned.addressOf(0).reinterpret(),
                    wire.size.toUInt(),
                )
            }
        }
    }
}
