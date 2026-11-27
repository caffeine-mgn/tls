/**
 * Apple-семейство по имени K/N-таргета.
 *
 * ⚠️ Почему по строке, а не через `Family`. `buildSrc` намеренно не зависит от
 * класса `org.jetbrains.kotlin.konan.target.Family` (см. комментарий в
 * OpenSSLBuildTask: «buildSrc keeps its minimal classpath»). Попытка
 * импортировать Family в buildSrc даёт `Unresolved reference: kotlin` — у
 * buildSrc своя компиляция без K/N-классов в classpath.
 *
 * Имена таргетов стабильны и однозначны: macosArm64, macosX64, iosArm64,
 * iosX64, iosSimulatorArm64, tvos*, watchos*.
 */
object KonanFamily {

    private val APPLE_PREFIXES = listOf("macos", "ios", "tvos", "watchos")

    /** Apple ли таргет (по имени K/N-таргета: `macosArm64`, `iosArm64`, …). */
    fun isApple(targetName: String): Boolean {
        val lower = targetName.lowercase()
        return APPLE_PREFIXES.any { lower.startsWith(it) }
    }
}
