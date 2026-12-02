package pw.binom.tls.socket

import java.io.File
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Закрепление двух дефектов `SSLSession`, из-за которых рукопожатие не
 * начиналось, а данные бились.
 *
 * Стенд намеренно БЕЗ сокетов и без LDAP: два `SSLEngine` в одном процессе,
 * байты перекладываются вручную. Так дефект воспроизводится за секунды и не
 * зависит ни от раннера, ни от сети, ни от таймингов.
 *
 * История вопроса: в `kldap` (LDAPS через `TlsTunnel`) обе стороны вставали в
 * WANT_READ, клиент уходил в fallback при живом сервере. Симптом выглядел как
 * проблема LDAP, но жил в TLS-слое.
 */
class SslSessionHandshakeTest {

    private fun trustAll(): Array<TrustManager> = arrayOf(
        object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        },
    )

    private fun serverEngine(keyStore: File, pass: String): SSLEngine {
        val ks = KeyStore.getInstance("PKCS12")
        keyStore.inputStream().use { ks.load(it, pass.toCharArray()) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pass.toCharArray())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, null)
        return ctx.createSSLEngine().apply { useClientMode = false }
    }

    private fun clientEngine(): SSLEngine {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll(), null)
        return ctx.createSSLEngine("localhost", 0).apply { useClientMode = true }
    }

    /**
     * Очередь байтов в одном направлении.
     *
     * ⚠️ Зачем очередь, а не простой цикл «прочитал — записал».
     *
     * `writeNet` принимает столько, сколько влезает в буфер приёма, и может
     * вернуть 0: приёмник занят распаковкой предыдущего record. Простой цикл
     * в этом месте либо теряет остаток, либо крутится вхолостую. Направления
     * при этом независимы — TLS позволяет обеим сторонам писать одновременно,
     * поэтому остаток надо придержать и отдать на следующем шаге.
     */
    private class Pipe {
        var buf = ByteArray(0)
        var pos = 0
        var lim = 0
        val has: Boolean get() = pos < lim
    }

    /**
     * Один шаг перекачки `from` → `to`. Возвращает число переданных байт.
     * 0 означает «движения нет» — вызывающий решает, тупик это или нет.
     */
    private fun step(from: SSLSession, to: SSLSession, pipe: Pipe): Int {
        var progress = 0

        if (!pipe.has) {
            if (pipe.buf.isEmpty()) pipe.buf = ByteArray(64 * 1024)
            val n = from.readNet(pipe.buf, 0, pipe.buf.size)
            println("  readNet -> $n")
            if (n > 0) {
                pipe.pos = 0
                pipe.lim = n
            }
        }

        if (pipe.has) {
            val accepted = to.writeNet(pipe.buf, pipe.pos, pipe.lim - pipe.pos)
            if (accepted > 0) {
                pipe.pos += accepted
                progress += accepted
            } else {
                println("  writeNet=0 остаток=${pipe.lim - pipe.pos} (буфер приёма полон)")
            }
        }
        return progress
    }

    /**
     * Крутим обмен, пока обе стороны не замолчат.
     *
     * Сначала рукопожатие, затем — при необходимости — передача прикладных
     * данных. Прикладные читаются только когда запрошены: в рукопожатии их
     * нет, и вызов `readApp` там сбил бы состояние.
     */
    private fun pumpBoth(
        client: SSLSession,
        server: SSLSession,
        c2s: Pipe,
        s2c: Pipe,
        collectFor: SSLSession? = null,
        sink: StringBuilder? = null,
    ): Boolean {
        var total = 0
        repeat(64) {
            total += step(client, server, c2s)
            total += step(server, client, s2c)
            if (collectFor != null && sink != null) {
                val scratch = ByteArray(16 * 1024)
                while (true) {
                    val r = collectFor.readApp(scratch, 0, scratch.size)
                    if (r.bytes <= 0) break
                    sink.append(scratch.decodeToString(0, r.bytes))
                }
            }
        }
        return total > 0
    }

    /** Рукопожатие: начинает клиент, дальше — обмен до затишья. */
    private fun handshake(client: SSLSession, server: SSLSession, maxRounds: Int = 32): Int {
        // Первый writeApp производит ClientHello (app-данных не потребляется).
        client.writeApp(ByteArray(0), 0, 0)
        val c2s = Pipe()
        val s2c = Pipe()
        var rounds = 0
        while (rounds < maxRounds) {
            rounds++
            if (!pumpBoth(client, server, c2s, s2c)) {
                println("рукопожатие затихло на раунде $rounds")
                return rounds
            }
        }
        error("рукопожатие не завершилось за $maxRounds раундов")
    }

    @Test
    fun handshake_completes_and_data_round_trips() {
        val pass = "changeit"
        val ksFile = File.createTempFile("sslsession-test", ".p12").apply { deleteOnExit() }
        // keytool не умеет писать в существующий файл: открывает его как
        // хранилище и падает на разборе содержимого ("Tag number over 30").
        ksFile.delete()
        val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
        val proc = ProcessBuilder(
            keytool, "-genkeypair", "-alias", "test", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=localhost", "-validity", "1", "-storetype", "PKCS12",
            "-keystore", ksFile.absolutePath, "-storepass", pass, "-keypass", pass,
        ).redirectErrorStream(true).start()
        val keytoolOut = proc.inputStream.bufferedReader().readText()
        assertEquals(0, proc.waitFor(), "keytool не смог создать хранилище: $keytoolOut")

        val client = SSLSession(clientEngine())
        val server = SSLSession(serverEngine(ksFile, pass))

        handshake(client, server)

        /*
         * Дефект №1 (невыставленный режим `netOut` перед wrap) проявлялся
         * именно здесь: без него ClientHello не уходил в сеть, обе стороны
         * молчали, и следующий writeApp возвращал WANT_READ с нулём байт.
         */
        val payload = "hello over tls\n".encodeToByteArray()
        val status = client.writeApp(payload, 0, payload.size)
        println("после рукопожатия: state=${status.state} bytes=${status.bytes}")
        assertEquals(
            payload.size, status.bytes,
            "writeApp не принял данные: state=${status.state} — рукопожатие не состоялось",
        )

        val c2sData = Pipe()
        val s2cData = Pipe()
        val received = StringBuilder()
        pumpBoth(client, server, c2sData, s2cData, collectFor = server, sink = received)

        assertEquals(
            payload.decodeToString(), received.toString(),
            "данные дошли искажёнными или не дошли",
        )

        client.close()
        server.close()
    }

    /**
     * Дефект №2 отдельно: `writeNet` обязан принимать частично и говорить
     * правду о принятом. Раньше он либо бросал BufferOverflowException, либо
     * возвращал `length`, даже приняв меньше — и остаток терялся.
     */
    @Test
    fun write_net_reports_accepted_bytes_not_requested() {
        val client = SSLSession(clientEngine())
        // Больше буфера приёма: заведомо не влезет целиком.
        val huge = ByteArray(1024 * 1024)
        val accepted = client.writeNet(huge, 0, huge.size)

        assertTrue(
            accepted in 1 until huge.size,
            "writeNet должен принять часть и сообщить реальное число, а не ${huge.size}",
        )
        client.close()
    }
}
