package pw.binom.tls.connector

import kotlinx.io.RawSink
import kotlinx.io.RawSource
import pw.binom.tls.SSLContext

/**
 * Выполняет рукопожатие как клиент и возвращает [TlsConnection] поверх
 * этого [RawSource] (peer → мы) и [sink] (мы → peer).
 *
 * Принимаются именно `RawSource`/`RawSink`, а не `Source`/`Sink`: обвязка
 * работает на нижнем уровне и не требует, чтобы транспорт буферизовал.
 * Если у вас `Source`, он подходит — `Source` наследует `RawSource`.
 *
 * Пример:
 * ```kotlin
 * val source: RawSource = /* читающая сторона сокета */
 * val sink: RawSink = /* пишущая сторона сокета */
 * val ctx = SSLContext.client()
 * val tls = source.tlsClient(sink, ctx, serverName = "example.com", port = 443)
 * tls.write("GET / HTTP/1.0\r\n\r\n".encodeToByteArray())
 * val n = tls.read(buf)
 * tls.close()
 * ```
 */
suspend fun RawSource.tlsClient(
    sink: RawSink,
    sslContext: SSLContext,
    serverName: String,
    port: Int = -1,
): TlsConnection = tlsConnect(this, sink, sslContext, serverName, port)

/** Серверный аналог [tlsClient]. */
fun RawSource.tlsServer(
    sink: RawSink,
    sslContext: SSLContext,
): TlsConnection = tlsServer(this, sink, sslContext)

/** Удобная обёртка: клиентский [SSLContext] с настройками по умолчанию и подключение. */
fun RawSource.tlsClient(
    sink: RawSink,
    serverName: String,
    port: Int = -1,
    trustAll: Boolean = false,
): TlsConnection = tlsConnect(this, sink, SSLContext.client(trustAll), serverName, port)

/** Удобная обёртка: серверный [SSLContext] с указанным сертификатом и ключом. */
fun RawSource.tlsServer(
    sink: RawSink,
    certChainDer: List<ByteArray>,
    privateKeyDer: ByteArray,
): TlsConnection = tlsServer(this, sink, SSLContext.server(certChainDer, privateKeyDer))
