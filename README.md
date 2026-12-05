> **Language**: English | [Русский](./README.ru.md)

# pw.binom.tls

A minimal **Kotlin/Multiplatform TLS library** — only the session. No crypto, no
PEM, no cert generation, no JCE wrapper. The public surface is the
`SSLSession` state machine + a kotlinx-io wrapper around `Source` /
`Sink`. Backed by JSSE on the JVM and OpenSSL 3 (via cinterop) on every
native target. Build anything else you need on top of these primitives, or
use [`dev.whyoleg.cryptography`](https://github.com/whyoleg/cryptography-kotlin)
for cert/keys.

## Status

**alpha.** Published to Maven Central as
[`pw.binom:tls`](https://central.sonatype.com/artifact/pw.binom/tls) (core)
and [`pw.binom:tls-connector`](https://central.sonatype.com/artifact/pw.binom/tls-connector)
(kotlinx-io wrapper) — see [Install](#install).

Full TLS handshake verified end-to-end on JVM and on
`linuxX64` (server + client, real cert, real network loopback). Other
native targets are wired (the Kotlin code compiles for all 11 of them)
but only exercised when a host with the right toolchain runs the test
— this CI has none. See [Tests](#tests) for the per-target matrix and
[Native OpenSSL](#native-openssl) for how the per-target .a files are
produced.

> **Upgrading from 0.1.0.** Release 0.1.1 split the library in two and
> renamed the packages. `SSLSession`, `SSLContext`, the config types and
> the exceptions moved `pw.binom.tls.socket` → `pw.binom.tls`; the
> kotlinx-io layer (`tlsConnect` / `tlsServer`, `TlsConnection`,
> `Source.tlsClient`, `asSource` / `asSink`) moved to
> `pw.binom.tls.connector` in the new `tls-connector` artifact. Add that
> dependency to keep the extension functions working.

## Install

Two artifacts: `tls` is the session itself, `tls-connector` is the
kotlinx-io wrapper on top of it. `tls-connector` exposes `tls` and
`kotlinx-io-core` transitively, so one line covers the wrapper; depend
on `tls` alone if you drive `SSLSession` yourself.

```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            // The Source/Sink layer (tlsClient, tlsServer, TlsConnection,
            // asSource, asSink) — brings pw.binom:tls along with it:
            implementation("pw.binom:tls-connector:0.1.1")
            // ...or the bare session, with no kotlinx-io:
            implementation("pw.binom:tls:0.1.1")
        }
    }
}
```

```groovy
// Groovy DSL
dependencies {
    implementation 'pw.binom:tls-connector:0.1.1'
    implementation 'pw.binom:tls:0.1.1'
}
```

Both artifacts publish all 13 targets of [Targets](#targets), so any
JVM, Android-JVM, Apple, Linux, Windows or `androidNative*` target of a
consumer resolves.

## Design

```
core  (pw.binom:tls)                commonMain
 └─ pw.binom.tls
      ├─ SSLSession          — lowest-level, byte-array, state machine (expect class)
      ├─ SSLContext          — client(...) / server(certChainDer, privateKeyDer) (expect class)
      ├─ TlsVersion / ServerTlsConfig / ClientTlsConfig / ClientCertificate
      └─ TLSException, TLSHandshakeException, TlsProtocolException

connector  (pw.binom:tls-connector) commonMain
 └─ pw.binom.tls.connector
      ├─ TlsConnection       — wrapper over the byte channel; blocking read / write / close
      ├─ tlsConnect / tlsServer — handshake factories over a RawSource / RawSink pair
      └─ RawSource.tlsClient / .tlsServer, TlsConnection.asSource() / .asSink()
```

There is **no** crypto module, **no** PEM module, **no** X.509 builder. The
library intentionally stops at the TLS boundary. Certs and keys are passed in
as raw DER bytes.

## Examples

The library is **transport-agnostic**: you bring your own byte channel
under TLS (kotlinx-io `RawSource` / `RawSink`, ktor-network, java.nio,
raw sockets, anything — a kotlinx-io `Source` / `Sink` or `Buffer`
qualifies, since both extend the `Raw*` types). The library wraps that
transport in `SSLSession` and gives you either the blocking
[`TlsConnection`](#5-tlsconnection--blocking-wrapper-rawsource-rawsink)
or a raw
[`SSLSession`](#4-sslsesession--drive-the-state-machine-yourself)
state machine.

### 1. TLS client — kotlinx-io extensions over any byte transport

```kotlin
// Any kotlinx-io Source/Sink pair works — ktor-network, raw socket, etc.
val source: Source = /* read side of your TCP socket */
val sink:   Sink   = /* write side of your TCP socket */

val ctx = SSLContext.client(trustAll = false)               // system trust store
val tls = source.tlsClient(
    sink        = sink,
    sslContext  = ctx,
    serverName  = "example.com",
    port        = 443,
)

tls.write(
    "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        .encodeToByteArray(),
)

val buf = ByteArray(8192)
val n = tls.read(buf)                                       // decrypted plaintext
println(buf.copyOf(n).decodeToString())
tls.close()
```

### 2. TLS server — cert chain + PKCS#8 private key as DER

```kotlin
// Cert chain is leaf-first. Private key is PKCS#8 DER (RSA or EC).
val certChainDer  = listOf(leafCertDer, intermediateCertDer) // List<ByteArray>
val privateKeyDer: ByteArray = pkcs8Bytes

val ctx = SSLContext.server(certChainDer, privateKeyDer)

suspend fun handle(clientSource: Source, clientSink: Sink) {
    val tls = clientSource.tlsServer(clientSink, ctx)
    // ... read/write application-layer bytes ...
    tls.close()
}
```

### 3. In-process loopback (two `Buffer`s)

`kotlinx-io` `Buffer` is both a `Source` and a `Sink`, so two
`Buffer`s give you a zero-network loopback — handy for unit tests:

```kotlin
val clientToServer = Buffer()
val serverToClient = Buffer()

val serverTls = clientToServer.tlsServer(
    sink       = serverToClient,
    sslContext = SSLContext.server(listOf(certDer), keyDer),
)
val clientTls = serverToClient.tlsClient(
    sink       = clientToServer,
    sslContext = SSLContext.client(trustAll = true),
    serverName = "test",
)

clientTls.write("ping".encodeToByteArray())
val buf = ByteArray(4)
val n = serverTls.read(buf)
check(buf.copyOf(n).decodeToString() == "ping")
```

### 4. `SSLSession` — drive the state machine yourself

If the coroutine wrapper doesn't fit (non-coroutine async backend, a
custom event loop, etc.), use `SSLSession` directly. `readNet` /
`writeNet` move TLS records between the engine and the transport;
`readApp` / `writeApp` move application bytes.

```kotlin
val session: SSLSession = ctx.clientSession(serverName = "example.com", port = 443)

val netBuf = ByteArray(16 * 1024)   // bytes to/from the peer (TLS records)
val appBuf = ByteArray(16 * 1024)   // plaintext

// 1) Drain anything the engine wants to send (ClientHello, etc.)
while (true) {
    val n = session.readNet(netBuf)
    if (n <= 0) break
    transport.write(netBuf, 0, n)
}

// 2) Send some application data
fun pumpOnce(src: ByteArray, off: Int, len: Int) {
    while (true) {
        val s = session.writeApp(src, off, len)
        when (s.state) {
            SSLSession.State.OK         -> return
            SSLSession.State.WANT_READ  -> { /* peer hasn't replied yet — read more */ }
            SSLSession.State.WANT_WRITE -> { drainNet() }                // drain pending records
            SSLSession.State.CLOSED     -> return
            SSLSession.State.ERROR      -> error("TLS error")
        }
    }
}
pumpOnce("hello".encodeToByteArray(), 0, 5)

// 3) Receive application bytes
fun readOnce(): Int? {
    val s = session.readApp(appBuf)
    return when (s.state) {
        SSLSession.State.OK         -> s.bytes
        SSLSession.State.WANT_READ  -> null   // nothing from peer yet
        SSLSession.State.WANT_WRITE -> { drainNet(); null }
        SSLSession.State.CLOSED     -> null
        SSLSession.State.ERROR      -> error("TLS error")
    }
}

fun drainNet() {
    while (true) {
        val n = session.readNet(netBuf)
        if (n <= 0) break
        transport.write(netBuf, 0, n)
    }
}
```

### 5. `TlsConnection` — blocking wrapper (`RawSource`, `RawSink`)

`TlsConnection` is the type returned by `source.tlsClient(...)` /
`source.tlsServer(...)` (and by the top-level `tlsConnect` /
`tlsServer` factories). Its constructor is `internal` — you never
build it by hand. The wrapper owns the WANT_* loop: `read` /
`write` are **blocking** (matching kotlinx-io 0.9.x `Source` /
`Sink` semantics) and lazily complete the TLS handshake as
data flows, so no separate "do handshake" call is needed.
Call them from a real thread or `Dispatchers.IO` — not from
inside a coroutine on a single-threaded dispatcher:

```kotlin
val tls: TlsConnection = source.tlsClient(
    sink        = sink,
    sslContext  = SSLContext.client(),
    serverName  = "example.com",
    port        = 443,
)
// handshake progresses implicitly as soon as you read/write.
tls.write("hello".encodeToByteArray())
val buf = ByteArray(1024)
val n   = tls.read(buf)
tls.close()
```

For non-coroutine callers (e.g. tests) the factories are plain
`fun` (not `suspend`) so no `runBlocking` is needed:

```kotlin
val tls = tlsConnect(source, sink, ctx, "example.com", 443)
```

### 5a. Bridge to plain kotlinx-io `Source` / `Sink`

If you need to feed the decrypted bytes into an API that takes a
kotlinx-io `Source` / `Sink` (parsers, transformers, loggers, etc.)
and you don't want to stay in coroutine land, `TlsConnection`
exposes itself via extension helpers:

```kotlin
val tlsSource: kotlinx.io.Source = tls.asSource()
val tlsSink:   kotlinx.io.Sink   = tls.asSink()

tlsSink.write(Buffer().also { it.write("hello".encodeToByteArray()) }, 5)
tlsSink.flush()

val recv = tlsSource.readByteArray()  // blocking; kotlinx-io 0.9.x Source/Sink semantics
```

The returned `Source` / `Sink` are **blocking** (kotlinx-io's
sealed `Source` / `Sink` interfaces are non-suspend) and
delegate straight to the blocking [TlsConnection.read] /
[TlsConnection.write]. Don't call them from inside a coroutine
already running on a single-threaded dispatcher — use a plain
thread or `Dispatchers.IO`.

Closing the bridge does **not** close the [TlsConnection] — call
`tls.close()` explicitly when you're done.

### 6. Notes on blocking IO

`TlsConnection.read` / `write` are blocking, matching `kotlinx-io`
0.9.x `Source` / `Sink` semantics. They will park whatever thread
they are called from — do not call from a single-threaded
dispatcher. Wrap long-lived calls if your coroutine is otherwise
CPU-bound:

```kotlin
withContext(Dispatchers.IO) {
    val n = tls.read(buf)
}
```

This is the same constraint as raw `kotlinx-io` sockets; a future
suspend-native IO backend could lift this transparently.

### `SSLSession` — the state machine (signature)

```kotlin
expect class SSLSession : AutoCloseable {
    enum class State { OK, WANT_READ, WANT_WRITE, CLOSED, ERROR }

    fun readNet(dst: ByteArray, offset: Int = 0, length: Int = dst.size - offset): Int
    fun writeNet(src: ByteArray, offset: Int = 0, length: Int = src.size - offset): Int
    fun readApp(dst: ByteArray, offset: Int = 0, length: Int = dst.size - offset): SSLStatus
    fun writeApp(src: ByteArray, offset: Int = 0, length: Int = src.size - offset): SSLStatus
    fun shutdown()
    override fun close()
}
```

`readApp` / `writeApp` return `SSLStatus(state, bytes)`; the caller drives the
WANT_READ / WANT_WRITE loop, pumps `readNet` / `writeNet` against the
transport, and tries again. The semantics intentionally mirror OpenSSL's
`BIO_read` / `BIO_write` / `SSL_read` / `SSL_write`.

## Targets

| Target                 | TLS impl                | Link                          |
|------------------------|-------------------------|-------------------------------|
| `jvm`                  | `javax.net.ssl.SSLEngine` (JSSE) | JDK built-ins          |
| `linuxX64`             | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `linuxArm64`           | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `androidNativeArm32`   | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `androidNativeArm64`   | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `androidNativeX64`     | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `androidNativeX86`     | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `mingwX64`             | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `iosArm64`             | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `iosX64`               | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `iosSimulatorArm64`    | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |
| `macosArm64`           | OpenSSL 3 (cinterop)    | self-built `libssl.a` + `libcrypto.a` |

Both artifacts publish **all** of these targets to Maven Central, so a
consumer on any of them resolves Gradle-metadata-wise the same way it
pulls kotlinx-io or OkHttp — Android application consumers (minSdk 24+)
pick up the JVM jar, native Android code picks up `androidNative*`
(Kotlin/Native → NDK), which link the self-built OpenSSL `.a` files.

Native targets link against `libssl.a` / `libcrypto.a` that this project
**builds itself** (see [Native OpenSSL](#native-openssl)) — nothing is
pulled from an external prebuilt or the system OpenSSL. This avoids the
GLIBC versioned-symbol mismatch a system `libssl.so.3` would introduce
against the LLVM 21 toolchain. The cinterop parses OpenSSL headers from
`src/nativeInterop/cinterop/openssl/` (the vendored 162-header OpenSSL
3.0.3 set), scoped via `headerFilter = openssl/**` so system headers
(`<bits/floatn.h>` on aarch64, etc.) never enter the parse.

> `dev.whyoleg.cryptography:cryptography-provider-openssl3-prebuilt` ships a
> prebuilt `libcrypto.a` (12 MB) but **no `libssl.a`** — whyoleg is a
> crypto-primitives library, not a TLS one, and its prebuilt covers the
> primitives only. Switching to it for this library would require
> additional plumbing (extract the `.a`, link it next to a libssl that
> matches the same GLIBC).

## Tests

| Test                                  | commonTest | jvmTest | linuxX64Test |
|---------------------------------------|------------|---------|---------------|
| `TlsConnectionKotlinxIoTest`          | ✅          | ✅       | ✅             |
| `TlsEndToEndTest` (server+client e2e) | ✅ (1)      | ✅       | ✅             |
| `SslContextConfigTest`                | -          | ✅       | -             |
| `NativeSslContextSmokeTest`           | -          | -       | ✅             |

(1) `TlsEndToEndTest` lives in `commonTest` and runs identically on
every target via a single `LoopbackServer` / `loopbackConnect` built on
**ktor-network** (`io.ktor:ktor-network:3.6.0`, test-only dep). The
same common source compiles for JVM and all native targets — there is
no per-platform `expect`/`actual` split for the loopback fixture.

## Native OpenSSL

Native targets don't depend on any prebuilt `.a` from outside the repo.
On the first native build Gradle runs three tasks:

1. `:downloadSsl` — fetches
   `https://github.com/openssl/openssl/archive/refs/tags/openssl-3.0.3.zip`
   into `build/openssl/openssl-3.0.3.zip`.
2. `:extractSsl` — unzips it into `build/openssl/source/`.
3. `:buildOpenssl<Target>` (one per native target) — `cd build/openssl/source
   && ./Configure <target> no-shared no-tests no-ui-console no-asm no-async
   no-err no-psk no-srp no-cms no-ts enable-tls1_3 && make -j$(nproc)
   build_libs`. The resulting `libssl.a` + `libcrypto.a` are copied to
   `build/openssl/<arch>/` and embedded into the Kotlin/Native binary
   via `-include-binary`.

The cross toolchain (compiler, archiver, sysroot, per-target
`-target` / `--sysroot` / `--gcc-toolchain` / `-isystem` flags) comes from
the [`pw.binom.kn-clang`](https://github.com/caffeine-mgn/kn-clang-compiler-plugin)
plugin's `knClang.toolchain(target)`, which resolves everything from the
selected Kotlin/Native distribution's `konan.properties` and materialises any
missing sysroot/NDK/mingw into `~/.konan/dependencies/` on demand. So each
target is configured with exactly the flag set the Kotlin/Native backend
itself uses — no hand-rolled sysroot probing, no `$ANDROID_NDK_HOME`, no
Homebrew cross-`gcc`.

All three tasks are wired in
`buildSrc/src/main/kotlin/pw/binom/tls/gradle/OpenSSLBuildTask.kt` (the task
stays K/N-agnostic: it only receives a configure name, a CFLAGS line and an
env map). The 162 OpenSSL 3.0.3 headers needed by the cinterop (`def` and
`include` block) are vendored under `src/nativeInterop/cinterop/openssl/`
so the build doesn't depend on any external OpenSSL installation.

Two non-obvious CFLAGS details:

- Linux host builds pass `--gcc-toolchain=<gcc-8>` next to `--sysroot=…` so
  clang resolves the sysroot's glibc 2.19/2.25 headers (and libc) instead of
  the host gcc 16 headers. Without it, clang picks the host glibc 2.38+
  headers and the `.o` files reference versioned `__isoc23_strtol` /
  `__isoc23_strtoul` / `__isoc23_sscanf`, which the sysroot's libc does not
  define, and `ld.lld` fails the link.
- glibc sysroots additionally get `-D_GNU_SOURCE` (their `strcasecmp_l` is
  only declared under POSIX-2008 macros). Android's bionic must **not** see
  it — bionic's `strerror_r` returns `int`, and `_GNU_SOURCE` would make
  OpenSSL pick the GNU `char *` variant.

For Android we use the generic `linux-*` OpenSSL config names (not OpenSSL's
own `android-*` configs, which insist on a full NDK layout); the plugin's
flags already carry `-target *-linux-android` — which makes clang define
`__ANDROID__`, driving OpenSSL's bionic code paths — plus the bionic sysroot
and `-D__ANDROID_API__=21`.

## Build

```bash
./gradlew jvmTest           # JVM build + tests
./gradlew linuxX64Test      # Native build + tests (downloads + builds OpenSSL on first run)
./gradlew allTests          # every target's tests (jvm + 11 native)
./gradlew build             # everything
```

### Verification gate (pre-commit)

```bash
./gradlew ktlintFormat
./gradlew :ktlintCheck \
         :detektCommonMainSourceSet \
         :detektCommonTestSourceSet \
         jvmTest linuxX64Test
```

All five must be green before commit. `ktlintFormat` rewrites
trailing-comma / line-wrap style; the rest must finish without
errors. If `ktlintFormat` produced no diff on the second run, the
codebase is style-clean.

## Issues

Bug reports, feature requests, PRs:
[github.com/caffeine-mgn/tls/issues](https://github.com/caffeine-mgn/tls/issues)

## License

[Apache 2.0](./LICENSE).
