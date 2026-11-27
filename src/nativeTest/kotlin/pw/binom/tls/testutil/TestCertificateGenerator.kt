@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package pw.binom.tls.testutil

import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.LongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocPointerTo
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import openssl3.pw_free_buf
import openssl3.pw_generate_self_signed

/**
 * Native actual: **настоящая** генерация самоподписанного сертификата через
 * OpenSSL, а не заранее испечённый `CN=test`.
 *
 * Раньше здесь лежал зашитый серт и `throw` на любое другое имя. Для проверки
 * hostname этого мало: нужны минимум два разных CN (правильный и чужой), а для
 * mTLS — ещё и клиентский. Поэтому генерация на месте: RSA-2048, подпись
 * SHA-256, срок 100 лет (сгенерированное в тесте не должно протухать).
 */
actual object TestCertificateGenerator {

    actual fun generateSelfSigned(subject: String): TestCert {
        // Принимаем как "CN=name", так и голое имя.
        val cn = subject.removePrefix("CN=").trim()
        require(cn.isNotEmpty()) { "пустой CN" }

        return memScoped {
            // C: unsigned char **cert_out
            // allocPointerTo возвращает сам CPointerVar, а не CPointer<CPointerVar>;
            // поэтому тип не аннотируем — иначе несовпадение уровней указателя.
            val certOut = allocPointerTo<UByteVar>()
            val keyOut = allocPointerTo<UByteVar>()
            // C: long long *cert_len  (LongVar == C long long)
            val certLen = alloc<LongVar>()
            val keyLen = alloc<LongVar>()

            val ok = cn.encodeToByteArray().usePinned { pinned ->
                pw_generate_self_signed(
                    cn = pinned.addressOf(0).reinterpret(),
                    serial = 1L,
                    cert_out = certOut.ptr,
                    cert_len = certLen.ptr,
                    key_out = keyOut.ptr,
                    key_len = keyLen.ptr,
                )
            }
            if (ok == null) {
                error("pw_generate_self_signed failed для CN=$cn")
            }
            try {
                val certPtr = certOut.value ?: error("cert_out == null")
                val keyPtr = keyOut.value ?: error("key_out == null")
                val certDer = certPtr.readBytes(certLen.value.toInt())
                val keyDer = keyPtr.readBytes(keyLen.value.toInt())
                TestCert(certDer, keyDer)
            } finally {
                pw_free_buf(certOut.value)
                pw_free_buf(keyOut.value)
            }
        }
    }
}
