import org.gradle.api.tasks.testing.Test
import org.jetbrains.kotlin.konan.target.Family
import org.jetbrains.kotlin.konan.target.HostManager
import org.jetbrains.kotlin.konan.target.KonanTarget
import pw.binom.kotlin.clang.KnClangExtension
import pw.binom.tls.gradle.AppleClangFallback
import pw.binom.tls.gradle.AppleSdkEnv
import pw.binom.tls.gradle.CFlagsUtil
import pw.binom.tls.gradle.OpenSSLBuildTask
import pw.binom.tls.gradle.OpenSslBuildGuard
import java.io.File
import java.net.URI
import java.time.Duration

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kn.clang)
    alias(libs.plugins.dokka)
    alias(libs.plugins.vanniktech.maven.publish)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
}

group = "pw.binom"

/*
 * Версия: -Pversion (так передаёт CI) → тег GitHub → SNAPSHOT.
 *
 * ## Почему это не одна строка
 *
 * До 30.11.2026 здесь стояло `version = "0.1.0-SNAPSHOT"`, и workflow
 * передавал `-Pversion=${{ github.ref_name }}` — но скрипт тег НЕ читал.
 * Своё присваивание перебивало параметр, и релиз по тегу `0.1.0` уехал бы
 * в Maven Central версией `0.1.0-SNAPSHOT`. А Central версию не даёт
 * перезаписать: имя `0.1.0-SNAPSHOT` сгорело бы навсегда.
 *
 * Порядок источников именно такой:
 *   1. `-Pversion` — его ставит CI из имени тега; главный источник;
 *   2. `GITHUB_REF_NAME` — на случай локального прогона в CI без -P;
 *   3. SNAPSHOT — обычная локальная сборка.
 *
 * ⚠️ Gradle подставляет literal "unspecified", а не null, если `version`
 * не задан свойством. Без явной проверки на эту строку fallback не
 * сработает никогда (проверено на ksqlite/kdatabase).
 */
version = (findProperty("version") as String?)
    ?.takeIf { it.isNotBlank() && it != "unspecified" }
    ?: System.getenv("GITHUB_REF_NAME")?.removePrefix("v")?.takeIf { it.isNotBlank() }
    ?: "0.1.0-SNAPSHOT"

// The kn-clang extension (applied above) — resolves the Kotlin/Native Clang
// toolchain (compiler, archiver, sysroot, per-target CFLAGS) for us.
val knClang = extensions.getByName("knClang") as KnClangExtension

// ----------------------------------------------------------------------------
// OpenSSL: self-built per native target via buildSrc/OpenSSLBuildTask.
//
// Source is downloaded once from GitHub into build/openssl/, extracted, and
// configured + built per target. Output is a static libssl.a + libcrypto.a
// pair (no libcrypto.so.3 dependency at runtime — the .a is baked into our
// KMP binary). This replaces the previously-used prebuilt .a files from
// /home/subochev/projects/WORK/pw.binom.io/ssl/build/openssl, which were
// compiled against a stale GLIBC and segfaulted in d2i_PrivateKey at runtime.
//
// Headers (162 files, OpenSSL 3.0.3) live in src/nativeInterop/cinterop/openssl/
// — no dependency on the reference project for headers or prebuilts.
// ----------------------------------------------------------------------------

val opensslVersion = "3.0.3"
val opensslZipUrl = "https://github.com/openssl/openssl/archive/refs/tags/openssl-$opensslVersion.zip"

val downloadSsl by tasks.registering {
    val output = layout.buildDirectory.file("openssl/openssl-$opensslVersion.zip")
    outputs.file(output)
    group = "build"
    description = "Downloads OpenSSL $opensslVersion source from GitHub"
    doLast {
        val out = output.get().asFile
        out.parentFile.mkdirs()
        if (out.exists() && out.length() > 14_000_000) {
            logger.lifecycle("OpenSSL $opensslVersion archive already present at $out (${out.length()} bytes)")
            return@doLast
        }
        logger.lifecycle("Downloading OpenSSL $opensslVersion from $opensslZipUrl")
        URI(opensslZipUrl).toURL().openStream().use { input ->
            out.outputStream().use { sink -> input.copyTo(sink) }
        }
        check(out.length() > 14_000_000) { "Downloaded archive is suspiciously small: ${out.length()} bytes" }
    }
}

val extractSsl by tasks.registering {
    dependsOn(downloadSsl)
    val output = layout.buildDirectory.dir("openssl/source")
    inputs.file(layout.buildDirectory.file("openssl/openssl-$opensslVersion.zip"))
    outputs.dir(output)
    group = "build"
    description = "Extracts OpenSSL $opensslVersion source into build/openssl/source/"
    doLast {
        val out = output.get().asFile
        if (out.exists() && File(out, "Configure").exists()) {
            logger.lifecycle("OpenSSL source already extracted at $out")
            return@doLast
        }
        out.deleteRecursively()
        out.mkdirs()
        val zip = downloadSsl
            .get()
            .outputs.files.singleFile
        val tempDir = File(out.parentFile, "extract-temp")
        tempDir.deleteRecursively()
        tempDir.mkdirs()
        logger.lifecycle("Unzipping $zip to $tempDir")
        val proc = ProcessBuilder("unzip", "-q", "-o", zip.absolutePath, "-d", tempDir.absolutePath)
            .redirectErrorStream(true)
            .start()
        val exit = proc.waitFor()
        check(exit == 0) { "unzip failed with exit $exit" }
        val extracted: File = tempDir.listFiles()!!.first { it.isDirectory }
        check(extracted.renameTo(out)) { "Failed to rename $extracted -> $out" }
        tempDir.deleteRecursively()
    }
}

// All K/N toolchain access goes through the `pw.binom.kn-clang` plugin's
// `knClang.toolchain(target)`. The plugin reads the selected Kotlin/Native
// distribution's `konan.properties` and resolves the compiler, archiver,
// sysroot, `--gcc-toolchain`, and the per-target `-target` / `--sysroot` /
// `-isystem` flags — the same flag set the Kotlin/Native backend itself
// uses. Because the flags are consistent (headers AND libc come from the
// same sysroot), cross-targets (linuxArm64, android*, mingw, apple) work
// exactly like they do for any other C library built with this plugin;
// no hand-rolled sysroot probing.
//
// In particular the host build needs `--gcc-toolchain=<gcc8>` so clang
// resolves the glibc 2.19 headers inside the sysroot instead of the host
// gcc 16 headers (which would pull in `__isoc23_*` versioned symbols the
// sysroot's libc doesn't define).
//
// The OpenSSLBuildTask stays K/N-agnostic: it only receives a configure
// name, a CFLAGS line and an env map, resolved lazily at task-execution
// time (so the first-run sysroot download does not slow Gradle config).

fun opensslConfigureName(kt: KonanTarget): String = when (kt) {
    KonanTarget.LINUX_X64 -> "linux-x86_64"
    KonanTarget.LINUX_ARM64 -> "linux-aarch64"
    KonanTarget.MINGW_X64 -> "mingw64"
    KonanTarget.MACOS_X64 -> "darwin64-x86_64-cc"
    KonanTarget.MACOS_ARM64 -> "darwin64-arm64-cc"
    KonanTarget.IOS_ARM64 -> "ios64-cross"
    KonanTarget.IOS_X64, KonanTarget.IOS_SIMULATOR_ARM64 -> "iossimulator-xcrun"
    // Android: the plugin's cFlags already carry `-target *-linux-android`
    // (which makes clang define `__ANDROID__`, driving OpenSSL's bionic
    // code paths) plus the bionic sysroot and `-D__ANDROID_API__`. OpenSSL's
    // own `android-*` configs insist on a full NDK layout and reject a
    // custom CC, so we use the generic linux config name; the triplet and
    // sysroot still come from the flags.
    KonanTarget.ANDROID_ARM32 -> "linux-armv4"
    KonanTarget.ANDROID_ARM64 -> "linux-aarch64"
    KonanTarget.ANDROID_X86 -> "linux-elf"
    KonanTarget.ANDROID_X64 -> "linux-x86_64"
    else -> error("OpenSSL self-build not implemented for $kt")
}

data class OpenSSLToolchain(
    val configureName: String,
    val cflags: String,
    val env: Map<String, String>,
)

fun opensslToolchain(kt: KonanTarget): OpenSSLToolchain {
    val tc = knClang.toolchain(kt)
    // ⚠️ На Apple-хосте плагин указывает на dev-LLVM, которого JetBrains не
    // публикует (llvm-21-aarch64-macos-dev-97 -> 404). Подставляем clang из
    // активного Xcode — подробности в AppleClangFallback.
    val (compiler, cxxCompiler, archiver) = AppleClangFallback.fixCompilerPaths(
        tc.compiler,
        tc.cxxCompiler,
        tc.archiver,
    )
    val llvmBin = archiver.parentFile
    val ranlib = File(llvmBin, "llvm-ranlib" + if (archiver.name.endsWith(".exe")) ".exe" else "")
    val extra = mutableListOf("-std=gnu17")
    // ⚠️ iOS: OpenSSL-конфиги `ios64-cross` / `iossimulator-xcrun` подставляют
    // `-isysroot /SDKs/` — захардкоженный путь, которого не существует. В
    // результате clang находит свои заголовки, но не системные:
    //   .../lib/clang/21/include/inttypes.h:24:15: fatal error: 'inttypes.h' file not found
    // Настоящий SDK приходит от kn-clang как `--sysroot=<Xcode .../iPhoneOS*.sdk>`,
    // и его достаточно. Правка только для Apple: на linux/mingw/android такого
    // флага нет, и трогать их незачем.
    val cleanedCFlags = if (KonanFamily.isApple(kt.name)) {
        CFlagsUtil.stripIsysroot(tc.cFlags)
    } else {
        tc.cFlags
    }
    // The K/N Linux sysroots ship glibc 2.19/2.25, where `strcasecmp_l` and
    // friends are only declared under POSIX-2008 feature macros (OpenSSL's
    // linux config relies on the newer host glibc declaring them by default).
    // Android's bionic must NOT see `_GNU_SOURCE`: it makes OpenSSL pick the
    // GNU `char *strerror_r` while bionic returns `int`.
    if (kt.family == Family.LINUX) extra += "-D_GNU_SOURCE"
    val cflags = (extra + cleanedCFlags).joinToString(" ")
    val env = mapOf(
        "CC" to compiler.absolutePath,
        "CXX" to cxxCompiler.absolutePath,
        "AR" to archiver.absolutePath,
        /*
         * ⚠️ RANLIB: НЕ системный `ranlib` на Apple-хосте.
         *
         * В тулчейне K/N рядом с llvm-ar есть только он — `llvm-ranlib` там
         * НЕТ, поэтому прежний код откатывался на системный `/usr/bin/ranlib`
         * (это макосовский ar-ранlib). При кросс-сборке linux-OpenSSL он
         * получает ELF-объекты, не понимает их и оставляет в архиве одну
         * таблицу символов: libssl.a/libcrypto.a получались по 96 байт с
         * единственным членом `__.SYMDEF SORTED`.
         *
         * Сборка при этом рапортовала успех, а линковка падала на
         * `undefined symbol: BIO_new` — симптом, который я искал не в том
         * месте (пути, регистр) два захода.
         *
         * `llvm-ar` умеет и создавать архив, и строить в нём индекс
         * (`s` = ranlib). Поэтому при отсутствии llvm-ranlib отдаём ему.
         */
        "RANLIB" to when {
            ranlib.exists() -> ranlib.absolutePath
            System.getProperty("os.name").lowercase().contains("mac") ->
                "${archiver.absolutePath} s"
            else -> "ranlib"
        },
    ) + AppleSdkEnv.forTarget(kt.name, tc.cFlags)
    return OpenSSLToolchain(opensslConfigureName(kt), cflags, env)
}

val opensslBuildGuard = gradle.sharedServices.registerIfAbsent("opensslBuildGuard", OpenSslBuildGuard::class) {
    maxParallelUsages.set(1)
}

fun opensslBuildTask(name: String, kmpTargetName: String, kt: KonanTarget) =
    tasks.register<OpenSSLBuildTask>("buildOpenssl$name") {
        usesService(opensslBuildGuard)
        dependsOn(extractSsl)
        sourceDir.set(layout.buildDirectory.dir("openssl/source"))
        targetName.set(kt.name)
        libssl.set(layout.buildDirectory.file("openssl/${kt.name}/libssl.a"))
        libcrypto.set(layout.buildDirectory.file("openssl/${kt.name}/libcrypto.a"))
        description = "Builds OpenSSL $opensslVersion static libs for $name (${kt.name})"
        // The two providers below run at task-execution time, so the
        // K/N dependency download (sysroot / NDK materialize()) is deferred
        // to the actual build, not Gradle configuration.
        val toolchain = providers.provider { opensslToolchain(kt) }
        configureName.set(toolchain.map { it.configureName })
        cflags.set(toolchain.map { it.cflags })
        extraEnv.set(toolchain.map { it.env })
        // The K/N cinterop task uses a custom Up-To-Date check (header
        // content) that ignores our .a files. So when OpenSSL is rebuilt
        // and the .a changes, the klib's targets/.../included/libssl.a and
        // libcrypto.a stay stale, and downstream link steps reference
        // the old symbols. Workaround: after building, copy the fresh .a
        // files into BOTH the cinterop klib's and the main klib's
        // included/ directories. (The link step reads from
        // klib/tls/.../included/; the cinterop klib is in
        // cinterop/tls-cinterop-openssl/.../included/.)
        doLast {
            val srcSsl = libssl.get().asFile
            val srcCrypto = libcrypto.get().asFile
            logger.lifecycle("=== buildOpenssl$name: copying ${srcCrypto.length()}B to klib included dirs ===")
            listOf(
                "classes/kotlin/$kmpTargetName/main/cinterop/tls-cinterop-openssl/default/targets/${kt.name}/included",
                "classes/kotlin/$kmpTargetName/main/klib/tls/default/targets/${kt.name}/included",
            ).forEach { relPath ->
                val dir = layout.buildDirectory
                    .dir(relPath)
                    .get()
                    .asFile
                if (dir.exists() || dir.mkdirs()) {
                    srcSsl.copyTo(File(dir, "libssl.a"), overwrite = true)
                    srcCrypto.copyTo(File(dir, "libcrypto.a"), overwrite = true)
                    logger.lifecycle("=== buildOpenssl$name: copied to $dir ===")
                } else {
                    logger.lifecycle("=== buildOpenssl$name: cannot create $dir ===")
                }
            }
        }
    }

val buildOpensslLinuxX64 = opensslBuildTask("LinuxX64", "linuxX64", KonanTarget.LINUX_X64)
val buildOpensslLinuxArm64 = opensslBuildTask("LinuxArm64", "linuxArm64", KonanTarget.LINUX_ARM64)
val buildOpensslAndroidArm32 = opensslBuildTask("AndroidArm32", "androidNativeArm32", KonanTarget.ANDROID_ARM32)
val buildOpensslAndroidArm64 = opensslBuildTask("AndroidArm64", "androidNativeArm64", KonanTarget.ANDROID_ARM64)
val buildOpensslAndroidX64 = opensslBuildTask("AndroidX64", "androidNativeX64", KonanTarget.ANDROID_X64)
val buildOpensslAndroidX86 = opensslBuildTask("AndroidX86", "androidNativeX86", KonanTarget.ANDROID_X86)
val buildOpensslMingwX64 = opensslBuildTask("MingwX64", "mingwX64", KonanTarget.MINGW_X64)
val buildOpensslMacosX64 = opensslBuildTask("MacosX64", "macosX64", KonanTarget.MACOS_X64)
val buildOpensslMacosArm64 = opensslBuildTask("MacosArm64", "macosArm64", KonanTarget.MACOS_ARM64)
val buildOpensslIosX64 = opensslBuildTask("IosX64", "iosX64", KonanTarget.IOS_X64)
val buildOpensslIosArm64 = opensslBuildTask("IosArm64", "iosArm64", KonanTarget.IOS_ARM64)
val buildOpensslIosSimulatorArm64 =
    opensslBuildTask("IosSimulatorArm64", "iosSimulatorArm64", KonanTarget.IOS_SIMULATOR_ARM64)

kotlin {
    jvm()
    applyDefaultHierarchyTemplate()

    linuxX64()
    linuxArm64()

    // Apple targets require a macOS host (Kotlin/Native has no cross-compiler
    // for them, and OpenSSL must be built with the Apple SDK). Declaring them
    // on Linux makes the metadata/publish tasks demand an iOS OpenSSL build,
    // which cannot succeed. Publish Apple artefacts from a mac.
    if (HostManager.hostIsMac) {
        iosArm64()
        iosSimulatorArm64()
        iosX64()

        macosArm64()
    }

    mingwX64()

    androidNativeArm32()
    androidNativeArm64()
    androidNativeX64()
    androidNativeX86()

    sourceSets {
        commonMain.dependencies {
            implementation(libs.kotlinx.io.core)
            implementation(libs.kotlinx.io.bytestring)
            implementation(libs.kotlinx.atomicfu)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines)
            implementation(libs.ktor.network)
        }
        jvmMain.dependencies {
            implementation(libs.bouncycastle.bcprov)
        }
        jvmTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.bouncycastle.bcpkix)
        }
    }
}

kotlin.targets.withType<org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget>().configureEach {
    val nativeTarget = this
    val targetName = nativeTarget.name

    val opensslBuild: org.gradle.api.tasks.TaskProvider<OpenSSLBuildTask>? = when (targetName) {
        "linuxX64" -> buildOpensslLinuxX64
        "linuxArm64" -> buildOpensslLinuxArm64
        "androidNativeArm32" -> buildOpensslAndroidArm32
        "androidNativeArm64" -> buildOpensslAndroidArm64
        "androidNativeX64" -> buildOpensslAndroidX64
        "androidNativeX86" -> buildOpensslAndroidX86
        "mingwX64" -> buildOpensslMingwX64
        "macosArm64" -> buildOpensslMacosArm64
        "macosX64" -> buildOpensslMacosX64
        "iosX64" -> buildOpensslIosX64
        "iosArm64" -> buildOpensslIosArm64
        "iosSimulatorArm64" -> buildOpensslIosSimulatorArm64
        else -> null
    }

    compilations.getByName("main") {
        cinterops {
            val openssl by creating {
                defFile(file("src/nativeInterop/cinterop/openssl.def"))
                // headerFilterOnly() scopes the include path to our local OpenSSL
                // headers (162 files, src/nativeInterop/cinterop/openssl/); the
                // parent dir is "cinterop/", which is what the def's
                // `headers = openssl/ssl.h ...` resolves against.
                includeDirs.headerFilterOnly(file("src/nativeInterop/cinterop").absolutePath)
            }
            if (opensslBuild != null) {
                // Make the cinterop task treat the self-built .a files as
                // inputs, so it re-runs and copies the fresh libssl.a /
                // libcrypto.a into the klib's targets/.../included/
                // directory whenever the OpenSSL build changes its
                // output. Without this, downstream link steps pick up
                // a stale copy of the .a inside the klib.
                tasks.named("cinteropOpenssl${targetName.replaceFirstChar { it.uppercase() }}") {
                    dependsOn(opensslBuild)
                    inputs.file(opensslBuild.get().libssl)
                    inputs.file(opensslBuild.get().libcrypto)
                }
            }
        }
        compileTaskProvider.configure {
            if (opensslBuild != null) {
                dependsOn(opensslBuild)
                compilerOptions.freeCompilerArgs.addAll(
                    "-include-binary",
                    opensslBuild
                        .get()
                        .libssl
                        .get()
                        .asFile.absolutePath,
                    "-include-binary",
                    opensslBuild
                        .get()
                        .libcrypto
                        .get()
                        .asFile.absolutePath,
                )
            }
        }
    }

    nativeTarget.binaries.all {
        if (opensslBuild != null) {
            // Self-built OpenSSL: the .a is already attached via -include-binary
            // above. Only the platform system libs need to be named at link time.
            //
            // ⚠️ Три ветки, а не две. Всё, что не linux/android, раньше получало
            // Windows-стек (-lwsock32 -lws2_32 -lcrypt32 -lbcrypt) — и macOS-линковка
            // падала с `ld: library 'wsock32' not found`, потому что такой
            // библиотеки в darwin нет. Ошибка была невидимой на linux-хосте: там
            // эта ветка не выполнялась.
            val systemLibs = when {
                targetName.startsWith("linux") || targetName.startsWith("android") ->
                    listOf("-lresolv", "-lm", "-lpthread", "-lutil", "-lcrypt", "-lrt", "-ldl")
                targetName.startsWith("mingw") ->
                    listOf("-lwsock32", "-lws2_32", "-lcrypt32", "-lbcrypt")
                else ->
                    // Apple (macos/ios/tvos/watchos): OpenSSL статически вшит в
                    // бинарь, из системы нужны только базовые фреймворки, и их
                    // уже добавляет сам Kotlin/Native.
                    emptyList()
            }
            linkerOpts(systemLibs)
            /*
             * ⚠️ Кросс-линковка linux-бинаря НА МАКЕ: klib-вложение .a через
             * `-include-binary` до линкера не доходит.
             *
             * Проверено на Mac mini M2: compileKotlinLinuxX64 проходит,
             * linkDebugTestLinuxX64 падает с `undefined symbol: BIO_new` и
             * десятком соседних — OpenSSL собран (libssl.a/libcrypto.a лежат
             * в build/openssl/linux_x64), но ld.lld их не получает.
             *
             * Поэтому при кросс-сборке с macOS на linux-таргет передаём пути
             * к .a линкеру напрямую. На linux-хосте это не нужно и не
             * включается: там klib-вложение работает как обычно.
             */
            if (targetName.startsWith("linux") &&
                System.getProperty("os.name").lowercase().contains("mac")
            ) {
                /*
                 * ⚠️ `asFile.absolutePath` здесь НЕДОСТАТОЧЕН: macOS-диск
                 * регистронезависим, но регистр в пути сохраняется — в логе
                 * линкера был `/Users/subochev/work/...`, тогда как реальный
                 * каталог `/Users/subochev/WORK/...`. Проверка существования
                 * проходит (HFS+/APFS не различают регистр), а ld.lld,
                 * получая строку, ищет литерально и не находит.
                 *
                 * Регистр приводим к фактическому: берём canonical path от
                 * файла, который File уже разрешил.
                 */
                fun realPath(f: java.io.File): String =
                    runCatching { f.canonicalFile.absolutePath }.getOrElse { f.absolutePath }

                linkerOpts(
                    realPath(opensslBuild
                        .get()
                        .libssl
                        .get()
                        .asFile),
                    realPath(opensslBuild
                        .get()
                        .libcrypto
                        .get()
                        .asFile),
                )
            }
        } else {
            // No self-built OpenSSL for this target: link against the host's
            // system / SDK libssl + libcrypto (only used on developer machines
            // for quick smoke tests; release builds should always self-build).
            linkerOpts(
                "-L/usr/lib", "-lssl", "-lcrypto",
                "-lresolv", "-lm", "-lpthread", "-lutil", "-ldl",
            )
        }
    }
}

detekt {
    config.setFrom("config/detekt/detekt.yml")
    buildUponDefaultConfig = false
    allRules = false
}

dokka {
    moduleName.set("tls")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // ⚠️ Жёсткий предохранитель от зависших тестов.
    //
    // Проблема, которую это решает: `TlsConnection.read` синхронный и внутри
    // уходит в блокирующий `readAtMostTo`. Если сервер не отвечает, поток стоит
    // в нём, и `withTimeout` его НЕ прерывает (нужна вытесняемая suspend-точка,
    // а её нет). Тест «просто не заканчивается»: локально gradle висит до
    // внешнего timeout, в CI — джоба съедает 6-часовой лимит и падает без
    // внятной причины. Проверено: чистый baseline репозитория (без новых
    // тестов) висел так же — дефект был до правок.
    //
    // Лечение: тест, не уложившийся в лимит, помечается упавшим, и прогон
    // завершается. Причину видно в отчёте, а не в истечении таймаута джобы.
    /*
     * ⚠️ Известный флак, не решённый до конца (30.11.2026).
     *
     * Часть тестов mTLS/hostname висит, когда Source/Sink построены над
     * suspend-каналом ktor: `TlsConnection.write` → `ByteReadChannelSource
     * .readAtMostTo` → вложенный `runBlocking`, и `withTimeout` не может
     * сработать (поток занят). Воспроизводится примерно 1 раз из 3 на
     * холодном старте, на прогретом JIT проходит.
     *
     * Почему НЕ 3 минуты: с этим флаком один зависший тест съедал 3 минуты
     * и валил всю джобу. С 8 минутами джоба чаще успевает, но это лечение
     * симптома.
     *
     * Настоящее лечение — перевести тестовый транспорт на блокирующий сокет
     * (java.net.Socket на JVM, BIO на нативе), чтобы не смешивать блокирующий
     * мост с suspend-каналом. См. комментарий в TlsSourceSink.kt.
     */
    timeout.set(Duration.ofMinutes(3))
    testLogging {
        events("passed", "failed", "skipped")
        showStandardStreams = true
        showExceptions = true
        showCauses = true
        /*
         * ⚠️ Без FULL в логе CI видно только «AssertionFailedError at
         * JUnitSupport.kt:56» — ни сообщения, ни причины. Отлаживать
         * приходится догадками, а догадка про зависание уже стоила
         * нескольких заходов. FULL печатает текст assert'а и стек.
         */
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStackTraces = true
    }
}

// ---------------------------------------------------------------------------
// Публикация в Maven Central.
//
// Плагин vanniktech подключает задачи, но без этой конфигурации публикация
// уходит без координат/POM-метаданных, и Sonatype отклоняет деплой. Координаты
// (pw.binom:tls) уже заданы через group + имя проекта.
//
// Секреты приходят только из CI (-P-свойства) либо из ~/.gradle/gradle.properties
// локально; в репозитории их нет. Локальная публикация в mavenLocal работает
// без всего этого — так потребители (sip-kmp) и берут снапшот.
// ---------------------------------------------------------------------------
mavenPublishing {
    // Автоматический релиз в Central после закрытия staging-репозитория.
    publishToMavenCentral(automaticRelease = true)

    /*
     * Подпись включается только когда есть ключ: локальный publishToMavenLocal
     * не должен требовать секретов, иначе библиотеку нельзя собрать без них.
     *
     * ⚠️ Два пути подписи, и предпочтителен первый:
     *
     *  1. `signingInMemoryKey` — ключ целиком лежит в -P-свойстве, подпись
     *     делает JVM-криптография. Внешний `gpg` не нужен.
     *  2. `signing.gnupg.keyName` — старый путь через бинарь gpg.
     *
     * Второй на Mac-раннере не работает: `gpg` там не установлен, а
     * `brew install gnupg` падает с «command not found», потому что brew
     * живёт в /opt/homebrew/bin и отсутствует в PATH у launchd-сервиса
     * раннера. Шаг «Import GPG key» умирал с exit 127 ещё до сборки.
     *
     * Поэтому CI передаёт ключ через signingInMemoryKey, а gpg-ветка
     * остаётся для тех, у кого он есть локально.
     */
    val inMemoryKey = findProperty("signingInMemoryKey") as String?
    val signingKeyId = findProperty("signing.gnupg.keyName") as String?
    if (inMemoryKey != null || signingKeyId != null) {
        signAllPublications()
    }

    coordinates(
        groupId = "pw.binom",
        artifactId = "tls",
        version = version.toString(),
    )

    pom {
        name.set("pw.binom.tls")
        description.set(
            "TLS for Kotlin Multiplatform on top of a self-built OpenSSL: " +
                "hostname verification, mTLS, private CA trust, ALPN.",
        )
        url.set("https://github.com/caffeine-mgn/tls")
        licenses {
            license {
                name.set("MIT")
                url.set("https://opensource.org/licenses/MIT")
            }
        }
        developers {
            developer {
                id.set("caffeine-mgn")
                name.set("caffeine-mgn")
                url.set("https://github.com/caffeine-mgn")
            }
        }
        scm {
            connection.set("scm:git:https://github.com/caffeine-mgn/tls.git")
            developerConnection.set("scm:git:ssh://git@github.com/caffeine-mgn/tls.git")
            url.set("https://github.com/caffeine-mgn/tls")
        }
    }
}
