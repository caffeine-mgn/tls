/*
 * Корень: версия, общие настройки, агрегация.
 *
 * Сборка живёт в модулях:
 *   :core      — чистый TLS, байты внутрь и наружу, без транспорта;
 *   :connector — обвязка над kotlinx-io (RawSource/RawSink).
 *
 * См. MODULES.md — зачем именно так.
 */

plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kn.clang) apply false
    alias(libs.plugins.dokka)
    alias(libs.plugins.vanniktech.maven.publish) apply false
    alias(libs.plugins.detekt) apply false
    alias(libs.plugins.ktlint) apply false
}

group = "pw.binom"

/*
 * Версия: -Pversion (так передаёт CI) → тег GitHub → SNAPSHOT.
 *
 * ## Почему это не одна строка
 *
 * Раньше здесь стояло `version = "0.1.0-SNAPSHOT"`, и workflow передавал
 * `-Pversion=${{ github.ref_name }}` — но скрипт тег НЕ читал. Своё
 * присваивание перебивало параметр, и релиз по тегу `0.1.0` уехал бы в
 * Maven Central версией `0.1.0-SNAPSHOT`. А Central версию не даёт
 * перезаписать: имя сгорело бы навсегда.
 *
 * Порядок источников именно такой:
 *   1. `-Pversion` — его ставит CI из имени тега; главный источник;
 *   2. `GITHUB_REF_NAME` — на случай локального прогона в CI без -P;
 *   3. SNAPSHOT — обычная локальная сборка.
 *
 * ⚠️ Gradle подставляет literal "unspecified", а не null, если `version` не
 * задан свойством. Без явной проверки на эту строку fallback не сработает
 * никогда (проверено на ksqlite/kdatabase).
 */
val projectVersion: String = (rootProject.findProperty("version") as String?)
    ?.takeIf { it.isNotBlank() && it != "unspecified" }
    ?: System.getenv("GITHUB_REF_NAME")?.removePrefix("v")?.takeIf { it.isNotBlank() }
    ?: "0.1.0-SNAPSHOT"

allprojects {
    version = projectVersion
    group = "pw.binom"
}
