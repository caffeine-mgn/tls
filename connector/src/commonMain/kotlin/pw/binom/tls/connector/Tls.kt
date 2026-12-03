package pw.binom.tls.connector

import kotlinx.io.RawSink
import kotlinx.io.RawSource
import pw.binom.tls.SSLContext
import pw.binom.tls.SSLSession

/**
 * Starts a TLS handshake as the client and returns a [TlsConnection].
 *
 * The handshake is driven by the [TlsConnection]'s read/write calls — the
 * underlying [SSLSession] will move through the handshake states as data
 * flows in and out, and reads/writes only return plaintext once the
 * handshake is complete. The user doesn't need to call any separate
 * "do handshake" function.
 */
fun tlsConnect(
    source: RawSource,
    sink: RawSink,
    sslContext: SSLContext,
    serverName: String,
    port: Int = -1,
): TlsConnection {
    val session = sslContext.clientSession(serverName, port)
    return TlsConnectionFactory.handshaken(
        session = session,
        source = source,
        sink = sink,
        handshake = { session.handshake(it) },
    )
}

/** Server-side counterpart of [tlsConnect]. */
fun tlsServer(
    source: RawSource,
    sink: RawSink,
    sslContext: SSLContext,
): TlsConnection {
    val session = sslContext.serverSession()
    return TlsConnectionFactory.handshaken(
        session = session,
        source = source,
        sink = sink,
        handshake = { session.handshake(it) },
    )
}
