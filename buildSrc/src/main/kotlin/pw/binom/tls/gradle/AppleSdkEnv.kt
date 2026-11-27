package pw.binom.tls.gradle

import java.io.File

/**
 * Переменные окружения, которые ждёт OpenSSL от iOS-конфигов.
 *
 * ⚠️ `-isysroot /SDKs/` в командной строке — НЕ от kn-clang. Это OpenSSL:
 * конфиг `ios64-cross` (и `iossimulator-xcrun`) собирает флаг как
 * `-isysroot $(CROSS_TOP)/SDKs/$(CROSS_SDK)`. Если `CROSS_TOP` не задан,
 * получается ровно `/SDKs/` — путь, которого не существует. Отсюда ошибка:
 *
 * ```
 * lib/clang/21/include/inttypes.h:24:15: fatal error: 'inttypes.h' file not found
 * ```
 *
 * clang находит свои заголовки, но не системные, потому что sysroot битый.
 * Чистить флаг из `tc.cFlags` бесполезно — его там нет; надо задать переменные.
 *
 * Значения выводим из `--sysroot=<...>/Platforms/<X>/Developer/SDKs/<Y>.sdk`,
 * который kn-clang уже передаёт: `CROSS_TOP` — это `<...>/Developer`,
 * `CROSS_SDK` — имя `<Y>.sdk`.
 */
object AppleSdkEnv {

    /**
     * @param cFlags флаги от kn-clang, где ищем `--sysroot=`
     * @return переменные для OpenSSL Configure (пустая карта, если не iOS)
     */
    fun forFlags(cFlags: List<String>): Map<String, String> {
        val sysroot = cFlags
            .firstOrNull { it.startsWith("--sysroot=") }
            ?.removePrefix("--sysroot=")
            ?: cFlags.firstOrNull { it.startsWith("-sysroot=") }?.removePrefix("-sysroot=")
            ?: return emptyMap()

        val sdkDir = File(sysroot)
        // .../Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk
        val sdkName = sdkDir.name.ifEmpty { return emptyMap() }
        val developerDir = sdkDir.parentFile?.parentFile ?: return emptyMap()

        return mapOf(
            "CROSS_TOP" to developerDir.absolutePath,
            "CROSS_SDK" to sdkName,
            // iOS-сборка OpenSSL дополнительно смотрит сюда.
            "CROSS_COMPILE" to "",
        )
    }
}
