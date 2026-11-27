package pw.binom.tls.gradle

import java.io.File

/**
 * Фолбэк на системный clang для Apple-хостов.
 *
 * ⚠️ Зачем это нужно (проверено на живом macOS-раннере).
 *
 * `pw.binom.kn-clang` берёт пути к clang из `konan.properties` выбранной
 * K/N-дистрибуции. Для macOS там стоит:
 *
 * ```
 * llvmHome.macos_arm64 = $llvm.macos_arm64.dev   -> llvm-21-aarch64-macos-dev-97
 * ```
 *
 * То есть **dev**-сборка LLVM, которую JetBrains не публикует: на macOS
 * компилятор берётся из Xcode, и отдельный `llvm-*-macos-essentials` не
 * раздаётся (в отличие от linux/mingw). Проверено запросами:
 *   llvm-21-aarch64-macos-essentials-97.tar.gz  -> 404
 *   llvm-21-aarch64-macos-dev-97.tar.gz         -> 404
 *   llvm-16.0.0-aarch64-macos-essentials-80.tar.gz -> 200  (старая схема)
 *
 * Поэтому на Apple-хосте сборка OpenSSL падала с
 *   /bin/sh: .../llvm-21-aarch64-macos-dev-97/bin/clang: No such file or directory
 *
 * Решение: для Apple-таргетов подставляем clang/ar/ranlib из активного
 * Xcode toolchain (`xcrun -f clang`). Это ровно тот компилятор, которым
 * K/N и сам пользуется на macOS — плагин просто указывает на него по
 * неверному пути.
 */
object AppleClangFallback {

    /** Хост — Apple? */
    fun isAppleHost(): Boolean =
        System.getProperty("os.name").orEmpty().lowercase().let {
            it.contains("mac") || it.contains("darwin")
        }

    /**
     * Найти инструмент через `xcrun -f <name>`.
     *
     * `xcrun` — штатный способ спросить активный Xcode, какой бинарь
     * использовать: он учитывает выбранный developer dir и SDK. Ручной
     * `xcode-select -p` + дописывание пути ломается на beta-Xcode и на
     * кастомных toolchain'ах.
     */
    fun findTool(name: String): File? {
        if (!isAppleHost()) return null
        return try {
            val proc = ProcessBuilder("xcrun", "-f", name)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText().trim()
            val code = proc.waitFor()
            if (code != 0 || out.isEmpty()) null else File(out).takeIf { it.exists() }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Подменить пути к компилятору на системные, если плагин указал на
     * несуществующий файл. Возвращает исходный набор, если всё на месте
     * или хост не Apple.
     */
    fun fixCompilerPaths(
        compiler: File,
        cxxCompiler: File,
        archiver: File,
    ): Triple<File, File, File> {
        if (!isAppleHost()) return Triple(compiler, cxxCompiler, archiver)
        if (compiler.exists() && cxxCompiler.exists()) {
            return Triple(compiler, cxxCompiler, archiver)
        }
        val clang = findTool("clang") ?: return Triple(compiler, cxxCompiler, archiver)
        val clangxx = findTool("clang++") ?: clang
        val ar = findTool("ar") ?: archiver
        return Triple(clang, clangxx, ar)
    }
}
