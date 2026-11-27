package pw.binom.tls.gradle

import java.io.File

/**
 * Переменные окружения `CROSS_TOP` / `CROSS_SDK` для iOS-сборки OpenSSL.
 *
 * ⚠️ Зачем. `-isysroot /SDKs/` в командной строке подставляет САМ OpenSSL,
 * а не kn-clang. Конфиг `ios64-cross` (и `iossimulator-xcrun`) собирает флаг как
 *
 * ```
 * -isysroot $(CROSS_TOP)/SDKs/$(CROSS_SDK)
 * ```
 *
 * и при пустом `CROSS_TOP` получается ровно `/SDKs/` — путь, которого нет.
 * Отсюда ошибка:
 *
 * ```
 * lib/clang/21/include/inttypes.h:24:15: fatal error: 'inttypes.h' file not found
 * ```
 *
 * clang находит свои заголовки, но не системные: sysroot битый.
 *
 * ⚠️⚠️ ТОЛЬКО для iOS/watchOS/tvOS. Для macOS задавать `CROSS_*` НЕЛЬЗЯ:
 * сборка там нативная, конфиг `darwin64-arm64-cc` кросс-переменных не ждёт, и
 * их presence ломает формирование `EX_LIBS` — линковка падает с
 * `ld: library 'wsock32' not found` (windows-библиотека в darwin-сборке).
 * Проверено на живом раннере: с CROSS_* для macOS — падение линковки,
 * без них — сборка проходит.
 */
object AppleSdkEnv {

    private val CROSS_FAMILIES = listOf("ios", "tvos", "watchos")

    /**
     * @param targetName имя K/N-таргета (`iosArm64`, `macosArm64`, …)
     * @param cFlags флаги от kn-clang, где ищем `--sysroot=`
     * @return переменные для окружения OpenSSL Configure; пусто, если не кросс-Apple
     */
    fun forTarget(targetName: String, cFlags: List<String>): Map<String, String> {
        val lower = targetName.lowercase()
        if (CROSS_FAMILIES.none { lower.startsWith(it) }) return emptyMap()

        val sysroot = cFlags
            .firstOrNull { it.startsWith("--sysroot=") }
            ?.removePrefix("--sysroot=")
            ?: cFlags.firstOrNull { it.startsWith("-sysroot=") }?.removePrefix("-sysroot=")
            ?: return emptyMap()

        val sdkDir = File(sysroot)
        val sdkName = sdkDir.name.ifEmpty { return emptyMap() }
        // .../Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk
        //   CROSS_TOP = .../Platforms/iPhoneOS.platform/Developer
        val developerDir = sdkDir.parentFile?.parentFile ?: return emptyMap()

        return mapOf(
            "CROSS_TOP" to developerDir.absolutePath,
            "CROSS_SDK" to sdkName,
        )
    }
}
