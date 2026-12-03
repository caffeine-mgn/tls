@file:OptIn(kotlin.experimental.ExperimentalNativeApi::class)

package pw.binom.tls.connector

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/**
 * Native end-to-end support check.
 *
 * OpenSSL is now self-built per target (see `build.gradle.kts` /
 * `OpenSSLBuildTask`), so the `.a` files match the target's own libc and
 * the full handshake works — the end-to-end test is enabled on native.
 */
actual fun isE2ESupported(): Boolean = true

/** Натив: отдельный OS-поток под клиентскую сторону тестов. */
@OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
actual fun clientDispatcher(): kotlinx.coroutines.CoroutineDispatcher =
    kotlinx.coroutines.newSingleThreadContext("tls-test-client")

/**
 * Натив: предел на блокирующий сценарий.
 *
 * Отдельного потока с ожиданием здесь нет — на нативе тест исполняется одним
 * потоком, а зависаний в этом месте не наблюдалось. Сценарий выполняется как
 * есть: врать про «таймаут» пустой заглушкой хуже, чем не иметь его вовсе.
 */
actual fun <T> runWithDeadline(timeoutMs: Long, body: suspend () -> T): T =
    kotlinx.coroutines.runBlocking { body() }

/**
 * Натив: настоящий отдельный поток.
 *
 * ⚠️ Синхронная заглушка здесь НЕДОПУСТИМА — проверено: с ней
 * `e2e_over_loopback` зависал на 120 с, потому что сервер вызывался прямо в
 * `startWorker`, блокировал единственный поток на `accept()`, и клиент не
 * запускался вовсе.
 *
 * Поток берём из `newSingleThreadContext`: на нативе это настоящий отдельный
 * OS-поток, а `runBlocking` внутри него получает собственный event loop.
 * Никакой конкуренции за общий пул — тот же приём, что спас JVM.
 */
@OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
actual fun startWorker(name: String, body: () -> Unit): WorkerHandle {
    val done = kotlinx.coroutines.CompletableDeferred<Throwable?>()
    val ctx = kotlinx.coroutines.newSingleThreadContext(name)
    CoroutineScope(ctx).launch {
        done.complete(runCatching { body() }.exceptionOrNull())
    }
    return object : WorkerHandle {
        override fun await(timeoutMs: Long): Throwable? = kotlinx.coroutines.runBlocking {
            try {
                kotlinx.coroutines.withTimeout(timeoutMs) { done.await() }
            } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                throw IllegalStateException(
                    "работа не завершилась за $timeoutMs мс — взаимная блокировка",
                )
            }
        }
    }
}

/** Натив: блокирующее создание loopback-сервера. */
actual fun loopbackServerBlocking(): LoopbackServer =
    kotlinx.coroutines.runBlocking { loopbackServer() }

/** Натив: блокирующее подключение. */
actual fun loopbackConnectBlocking(host: String, port: Int): LoopbackSocket =
    kotlinx.coroutines.runBlocking { loopbackConnect(host, port) }
