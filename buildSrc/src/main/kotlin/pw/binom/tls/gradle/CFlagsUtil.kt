package pw.binom.tls.gradle

/**
 * Утилиты для правки CFLAGS, приходящих от `pw.binom.kn-clang`.
 */
object CFlagsUtil {

    /**
     * Убрать флаг `-isysroot` вместе с его значением.
     *
     * ⚠️ Зачем. OpenSSL-конфиги для iOS (`ios64-cross`, `iossimulator-xcrun`)
     * подставляют `-isysroot /SDKs/` — захардкоженный несуществующий путь.
     * Настоящий SDK приходит от kn-clang отдельно как
     * `--sysroot=/Applications/Xcode.../iPhoneOS*.sdk`, и его достаточно.
     * Пока висит мусорный `-isysroot`, clang находит СВОИ заголовки
     * (`lib/clang/21/include/inttypes.h`), но не системные:
     *
     * ```
     * lib/clang/21/include/inttypes.h:24:15: fatal error: 'inttypes.h' file not found
     * ```
     *
     * ⚠️ Значение идёт ОТДЕЛЬНЫМ элементом списка, поэтому снимать надо пару.
     * Если убрать только сам флаг, `/SDKs/` останется как самостоятельный
     * аргумент, и clang попытается открыть его как входной файл.
     *
     * Поддерживаются обе формы записи: `-isysroot /SDKs/` (два элемента) и
     * `-isysroot/SDKs/` (один).
     */
    fun stripIsysroot(flags: List<String>): List<String> {
        val result = mutableListOf<String>()
        var i = 0
        while (i < flags.size) {
            val flag = flags[i]
            when {
                // склеенная форма: -isysroot/SDKs/
                flag.startsWith("-isysroot") && flag.length > "-isysroot".length -> {
                    i += 1
                }
                // раздельная форма: -isysroot + значение
                flag == "-isysroot" -> {
                    i += if (i + 1 < flags.size) 2 else 1
                }
                else -> {
                    result += flag
                    i += 1
                }
            }
        }
        return result
    }
}
