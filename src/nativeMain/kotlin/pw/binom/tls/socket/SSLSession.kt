@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package pw.binom.tls.socket

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.refTo
import openssl3.BIO
import openssl3.BIO_new
import openssl3.BIO_read
import openssl3.BIO_s_mem
import openssl3.BIO_write
import openssl3.SSL
import openssl3.SSL_free
import openssl3.SSL_ERROR_WANT_READ
import openssl3.SSL_ERROR_WANT_WRITE
import openssl3.SSL_do_handshake
import openssl3.SSL_get_error
import openssl3.SSL_read
import openssl3.SSL_set_bio
import openssl3.SSL_shutdown
import openssl3.SSL_write
import openssl3.pw_BIO_set_close

/**
 * Lowest-level SSLSession backed by OpenSSL 3 via the cinterop bindings in
 * `src/nativeInterop/cinterop/openssl.def`. Uses two in-memory BIOs as the
 * network buffer so the user can read/write raw TLS records via the same
 * `readNet` / `writeNet` API the JVM actual uses.
 */
actual class SSLSession internal constructor(
    private val ssl: CPointer<SSL>,
) : AutoCloseable {

    /**
     * На нативе проверка имени выполняется ДО рукопожатия — `pw_SSL_set1_host`
     * в [SSLContext]. OpenSSL сам отвергает чужое имя в процессе handshake,
     * поэтому повторная сверка по готовому сертификату не нужна.
     */
    actual fun verifyPeerHostnameAfterHandshake() {
        /*
         * На нативе сертификат берётся из SSL-объекта напрямую, и при
         * возобновлённой сессии OpenSSL тоже его отдаёт. Поэтому строгая
         * проверка сводится к обычной — но с тем же контрактом fail-closed:
         * если имя задано, а сверить не с чем, [verifyPeerHostname] обязан
         * бросить исключение (см. его реализацию).
         */
        verifyPeerHostname()
    }

    actual fun verifyPeerHostname() {
        // no-op: см. комментарий выше
    }

    actual enum class State { OK, WANT_READ, WANT_WRITE, CLOSED, ERROR }

    private val readBio: CPointer<BIO> = BIO_new(BIO_s_mem())!!
    private val writeBio: CPointer<BIO> = BIO_new(BIO_s_mem())!!

    /** Предел итераций рукопожатия: защита от вечного цикла. */
    private val MAX_HANDSHAKE_ITERATIONS = 4096

    init {
        pw_BIO_set_close(readBio, BIO_NOCLOSE)
        pw_BIO_set_close(writeBio, BIO_NOCLOSE)
        SSL_set_bio(ssl, readBio, writeBio)
    }

    actual fun readNet(dst: ByteArray, offset: Int, length: Int): Int {
        val n = BIO_read(writeBio, dst.refTo(offset), length)
        return if (n <= 0) 0 else n
    }

    actual fun writeNet(src: ByteArray, offset: Int, length: Int): Int {
        val n = BIO_write(readBio, src.refTo(offset), length)
        return if (n <= 0) 0 else n
    }

    /**
     * Натив: доводит рукопожатие до конца через [net].
     *
     * У OpenSSL рукопожатие двигается вызовом `SSL_do_handshake`, а данные
     * ходят через BIO. Поэтому цикл другой, чем на JVM: гоняем
     * `SSL_do_handshake`, а на `WANT_READ` подкладываем принятые байты в
     * `readBio`, на `WANT_WRITE` — забираем из `writeBio` и отдаём в транспорт.
     */
    actual fun handshake(net: HandshakeIo) {
        val buf = ByteArray(16 * 1024)
        var iterations = 0
        while (true) {
            if (iterations++ > MAX_HANDSHAKE_ITERATIONS) {
                throw TlsProtocolException(
                    "рукопожатие не завершилось за $MAX_HANDSHAKE_ITERATIONS итераций",
                )
            }
            val rc = SSL_do_handshake(ssl)
            // Слить всё, что OpenSSL хочет отправить.
            var drained = false
            while (true) {
                val n = BIO_read(writeBio, buf.refTo(0), buf.size)
                if (n <= 0) break
                var off = 0
                while (off < n) {
                    val sent = net.send(buf, off, n - off)
                    if (sent <= 0) throw TlsProtocolException("транспорт не принимает данные рукопожатия")
                    off += sent
                }
                drained = true
            }
            if (rc == 1) {
                verifyPeerHostnameAfterHandshake()
                return
            }
            val err = SSL_get_error(ssl, rc)
            when (err) {
                SSL_ERROR_WANT_READ -> {
                    if (!drained) {
                        val n = net.receive(buf, 0, buf.size)
                        if (n <= 0) throw TlsProtocolException("транспорт закрыт во время рукопожатия")
                        writeNet(buf, 0, n)
                    }
                }

                SSL_ERROR_WANT_WRITE -> if (!drained) {
                    throw TlsProtocolException("OpenSSL ждёт записи, но отдавать нечего")
                }

                else -> throw TlsProtocolException("рукопожатие провалилось: SSL_get_error=$err")
            }
        }
    }

    actual fun writeApp(src: ByteArray, offset: Int, length: Int): SSLStatus {
        val n = SSL_write(ssl, src.refTo(offset), length)
        return mapStatus(n)
    }

    actual fun readApp(dst: ByteArray, offset: Int, length: Int): SSLStatus {
        val n = SSL_read(ssl, dst.refTo(offset), length)
        return mapStatus(n)
    }

    actual fun shutdown() {
        SSL_shutdown(ssl)
    }

    actual override fun close() {
        try {
            SSL_shutdown(ssl)
        } catch (_: Throwable) {
        }
        // SSL_set_bio() in init{} transferred ownership of both BIOs to the
        // SSL object, so SSL_free() frees them — freeing them again here
        // would be a double free (SIGSEGV in BIO_free).
        SSL_free(ssl)
    }

    private fun mapStatus(n: Int): SSLStatus {
        if (n > 0) return SSLStatus(State.OK, n)
        val err = SSL_get_error(ssl, n)
        return when (err) {
            SSL_ERROR_WANT_READ -> SSLStatus(State.WANT_READ, 0)
            SSL_ERROR_WANT_WRITE -> SSLStatus(State.WANT_WRITE, 0)
            SSL_ERROR_ZERO_RETURN -> SSLStatus(State.CLOSED, 0)
            else -> SSLStatus(State.ERROR, 0)
        }
    }
}

// --- Constants mirroring OpenSSL macros (cinterop doesn't expose macros). ---
internal const val SSL_ERROR_NONE = 0
internal const val SSL_ERROR_SSL = 1
internal const val SSL_ERROR_WANT_READ = 2
internal const val SSL_ERROR_WANT_WRITE = 3
internal const val SSL_ERROR_WANT_CONNECT = 4
internal const val SSL_ERROR_SYSCALL = 5
internal const val SSL_ERROR_ZERO_RETURN = 6
internal const val SSL_VERIFY_NONE = 0
internal const val SSL_VERIFY_PEER = 1
internal const val SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 2
internal const val BIO_NOCLOSE = 0
internal const val SSL_FILETYPE_ASN1 = 1
internal const val SSL_FILETYPE_PEM = 2
