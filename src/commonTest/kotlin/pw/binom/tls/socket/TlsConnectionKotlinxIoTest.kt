package pw.binom.tls.socket

import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TlsConnectionKotlinxIoTest {

    @Test
    fun buffer_is_source_and_sink() {
        // Buffer is both a Source and a Sink, no adapter needed.
        val source = Buffer().also { it.write(byteArrayOf(1, 2, 3, 4, 5)) }
        val sink = Buffer()

        val got = source.readByteArray()
        assertTrue(
            got.contentEqualsCommon(byteArrayOf(1, 2, 3, 4, 5)),
            "got ${got.toList()}",
        )

        /*
         * ⚠️ `readByteArray()` БЕЗ аргумента читает до EOF и на незакрытом
         * Buffer висит вечно: Buffer — не файл, конца у него нет. Именно это
         * валило CI: тест «проходил» локально на прогретом JIT за секунды, а
         * на раннере стоял три минуты до таймаута Gradle.
         *
         * Читаем ровно столько, сколько записали. Буфер — и Source, и Sink
         * одновременно, поэтому «осушение» делается чтением известного
         * количества байт, а не до конца.
         */
        sink.write(byteArrayOf(10, 20, 30), 0, 3)
        sink.flush()
        val drained = sink.readByteArray(3)
        assertTrue(drained.contentEqualsCommon(byteArrayOf(10, 20, 30)), "drained ${drained.toList()}")
    }

    @Test
    fun ssl_status_toString() {
        val s = SSLStatus(SSLSession.State.OK, 42)
        assertTrue(s.toString().contains("OK"))
        assertTrue(s.toString().contains("42"))
        assertEquals(s, SSLStatus(SSLSession.State.OK, 42))
        assertEquals(s.hashCode(), SSLStatus(SSLSession.State.OK, 42).hashCode())
    }
}

private fun ByteArray.contentEqualsCommon(other: ByteArray): Boolean {
    if (size != other.size) return false
    for (i in indices) if (this[i] != other[i]) return false
    return true
}
