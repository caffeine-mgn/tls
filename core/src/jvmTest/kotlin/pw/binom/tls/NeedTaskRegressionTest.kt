package pw.binom.tls

import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLEngineResult.Status
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession as JavaxSSLSession
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Регрессия: `NEED_TASK` не должен превращаться в вечный `WANT_READ`.
 *
 * ## Что было сломано
 *
 * На JVM `SSLEngine` после `wrap`/`unwrap` может вернуть
 * `HandshakeStatus.NEED_TASK` — «выполни делегированную задачу (подпись,
 * ключевой обмен) и продолжай». `mapStatus` сводил это к `State.WANT_READ`, а
 * `runDelegatedTasks()` в `writeApp`/`readApp` не вызывался.
 *
 * Вызывающий, который ходит ТОЛЬКО через `writeApp`/`readApp`/`readNet`/
 * `writeNet` (кооперативный цикл в одном потоке-селекторе — так устроен
 * SIP-транспорт в `sip-kmp`, где блокирующий `handshake()` остановил бы
 * приём всех транспортов), видел `WANT_READ`, звал снова — и вечно получал
 * тот же `NEED_TASK`. Рукопожатие оставалось в одной фазе навсегда.
 *
 * Симптом снаружи: `writeApp(...) -> WANT_READ` бесконечным потоком, таймаут
 * соединения. Флак 1–2 из 12: JSSE отдаёт NEED_TASK не всегда, а когда
 * задача успевает понадобиться в неудачный момент.
 *
 * ## Что проверяет этот тест
 *
 * 1. `runDelegatedTasks()` вызывается из `mapStatus` при NEED_TASK — задача
 *    движка выполняется, а не остаётся висеть.
 * 2. После задач состояние пересчитывается по факту: NEED_WRAP → WANT_WRITE,
 *    NEED_UNWRAP → WANT_READ, FINISHED/NOT_HANDSHAKING → OK.
 * 3. `WANT_READ` на NEED_TASK больше не возвращается — это и был дефект.
 *
 * Подменный движок отдаёт NEED_TASK детерминированно, без зависимости от
 * таймингов настоящего JSSE: регрессия ловится мгновенно, а не «раз в
 * двенадцать соединений».
 */
class NeedTaskRegressionTest {

    /** Мини-движок: отдаёт заранее заданный статус и считает задачи. */
    private class FakeEngine(
        private val status: HandshakeStatus,
        private val afterTasks: HandshakeStatus = HandshakeStatus.NOT_HANDSHAKING,
        private val tasks: Int = 1,
    ) : SSLEngine() {
        var tasksRun = 0
        private var remaining = tasks

        override fun getDelegatedTask(): Runnable? {
            if (remaining <= 0) return null
            remaining--
            return Runnable { tasksRun++ }
        }

        override fun wrap(
            srcs: Array<out ByteBuffer>?,
            offset: Int,
            length: Int,
            dst: ByteBuffer,
        ): SSLEngineResult {
            return doOp(dst)
        }

        override fun wrap(src: ByteBuffer, dst: ByteBuffer): SSLEngineResult = doOp(dst)

        override fun unwrap(
            src: ByteBuffer,
            dsts: Array<out ByteBuffer>?,
            offset: Int,
            length: Int,
        ): SSLEngineResult = doOp(dsts?.firstOrNull() ?: ByteBuffer.allocate(0))

        override fun isInboundDone(): Boolean = false
        override fun isOutboundDone(): Boolean = false
        override fun setNeedClientAuth(need: Boolean) = Unit
        override fun getNeedClientAuth(): Boolean = false
        override fun setWantClientAuth(want: Boolean) = Unit
        override fun getWantClientAuth(): Boolean = false

        private fun doOp(dst: ByteBuffer): SSLEngineResult {
            // Первый вызов — NEED_TASK; после выполнения задач движок меняет
            // статус (как настоящий JSSE: задача закрыла фазу).
            if (tasksRun < tasks) {
                return SSLEngineResult(Status.OK, status, 0, 0)
            }
            return SSLEngineResult(Status.OK, afterTasks, 0, 0)
        }


        override fun beginHandshake() = Unit
        override fun closeInbound() = Unit
        override fun closeOutbound() = Unit
        /**
         * Как настоящий движок: пока задачи не выполнены — NEED_TASK, после —
         * фактическое состояние (иначе после runDelegatedTasks статус снова
         * «нужна задача», и это уже не тот движок, что в жизни).
         */
        override fun getHandshakeStatus(): HandshakeStatus =
            if (tasksRun < tasks) status else afterTasks
        override fun getUseClientMode(): Boolean = false
        override fun setUseClientMode(mode: Boolean) = Unit
        override fun getEnableSessionCreation(): Boolean = false
        override fun setEnableSessionCreation(flag: Boolean) = Unit
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun getEnabledCipherSuites(): Array<String> = emptyArray()
        override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit
        override fun getSupportedProtocols(): Array<String> = emptyArray()
        override fun getEnabledProtocols(): Array<String> = emptyArray()
        override fun setEnabledProtocols(protocols: Array<out String>?) = Unit
        /** Размеры буферов берутся из настоящей сессии: SSLSession их читает. */
        private val realSession: JavaxSSLSession = run {
            // Свой SSLContext без сертификатов: нужны только размеры буферов
            // (packetBufferSize/applicationBufferSize), которые SSLSession
            // читает из сессии.
            val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
            ctx.init(
                null,
                arrayOf(
                    object : javax.net.ssl.X509TrustManager {
                        override fun checkClientTrusted(
                            chain: Array<java.security.cert.X509Certificate>?,
                            authType: String?,
                        ) = Unit

                        override fun checkServerTrusted(
                            chain: Array<java.security.cert.X509Certificate>?,
                            authType: String?,
                        ) = Unit

                        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> =
                            emptyArray()
                    },
                ),
                java.security.SecureRandom(),
            )
            ctx.createSSLEngine("localhost", 5061).session
        }

        override fun getSession(): JavaxSSLSession = realSession
        override fun getHandshakeSession(): JavaxSSLSession? = null
        override fun getSSLParameters(): SSLParameters = SSLParameters()

    }

    @Test
    fun `NEED_TASK выполняет задачи и не возвращает WANT_READ`() {
        val engine = FakeEngine(status = HandshakeStatus.NEED_TASK)
        // Единственный конструктор — internal; тест в том же пакете, поэтому доступен.
        val session = SSLSession(engine)

        val status = session.writeApp(ByteArray(4), 0, 4)

        assertEquals(1, engine.tasksRun, "делегированная задача должна быть выполнена")
        assertEquals(
            SSLSession.State.OK,
            status.state,
            "после задач движок FINISHED/NOT_HANDSHAKING — ожидается OK, а не WANT_READ",
        )
    }

    @Test
    fun `NEED_TASK после задач с NEED_WRAP даёт WANT_WRITE`() {
        val engine = FakeEngine(
            status = HandshakeStatus.NEED_TASK,
            afterTasks = HandshakeStatus.NEED_WRAP,
        )
        val session = SSLSession(engine)

        val status = session.writeApp(ByteArray(4), 0, 4)

        assertEquals(1, engine.tasksRun)
        assertEquals(
            SSLSession.State.WANT_WRITE,
            status.state,
            "движок просит обёртку — транспорт должен писать, а не читать",
        )
    }

    @Test
    fun `NEED_TASK после задач с NEED_UNWRAP даёт WANT_READ`() {
        val engine = FakeEngine(
            status = HandshakeStatus.NEED_TASK,
            afterTasks = HandshakeStatus.NEED_UNWRAP,
        )
        val session = SSLSession(engine)

        val status = session.writeApp(ByteArray(4), 0, 4)

        assertEquals(1, engine.tasksRun)
        assertEquals(
            SSLSession.State.WANT_READ,
            status.state,
            "движок просит разбор — транспорт должен читать",
        )
    }

    /**
     * Главное, что сломалось: в цикле «зови, пока не OK/WANT_WRITE» вызов
     * НЕ ДОЛЖЕН крутиться вечно на одном и том же NEED_TASK.
     *
     * До фикса: состояние вечно WANT_READ, `tasksRun == 0`. После фикса:
     * задача выполнена, прогресс есть, статус сменился.
     */
    @Test
    fun `NEED_TASK не зацикливает WANT_READ`() {
        val engine = FakeEngine(status = HandshakeStatus.NEED_TASK)
        val session = SSLSession(engine)

        var state = SSLSession.State.WANT_READ
        var calls = 0
        while (state == SSLSession.State.WANT_READ && calls++ < 20) {
            state = session.writeApp(ByteArray(4), 0, 4).state
        }

        assertEquals(1, engine.tasksRun, "задача обязана выполниться")
        assertEquals(
            SSLSession.State.OK,
            state,
            "цикл WANT_READ должен завершиться за один заход (calls=$calls)",
        )
    }
}
