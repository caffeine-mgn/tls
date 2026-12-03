/*
 * Обвязка над kotlinx-io: `RawSource`/`RawSink` ⇄ чистый TLS.
 *
 * ⚠️ Это отдельный модуль по одной причине: ядро (`:core`) не должно знать
 * про kotlinx-io. Обвязка зависит от ядра, ядро от обвязки — никогда.
 *
 * Здесь же живёт блокирующая политика ожидания (дождаться данных, разгрузить
 * переполнение, отличить «пока нет» от EOF). Ядро этого не делает: оно
 * возвращает `WANT_READ`/`WANT_WRITE` и уходит. Поэтому неблокирующий или
 * корутинный адаптер сможет сесть на то же ядро, не переписывая шифр.
 *
 * См. MODULES.md в корне.
 */

import org.gradle.api.tasks.testing.Test
import org.jetbrains.kotlin.konan.target.HostManager
import java.time.Duration

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.dokka)
    alias(libs.plugins.vanniktech.maven.publish)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
}

group = "pw.binom"
version = rootProject.version

kotlin {
    jvm()
    applyDefaultHierarchyTemplate()

    linuxX64()
    linuxArm64()

    // Apple-цели объявляются только на macOS-хосте: Kotlin/Native не умеет
    // кросс-компилировать под Apple. Публикация Apple-артефактов — с мака.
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
            // Ядро: чистый TLS без транспорта.
            api(project(":core"))
            /*
             * kotlinx-io — единственная причина существования этого модуля.
             * Реализуем RawSource/RawSink, значит нужен api: потребитель
             * видит их в подписях функций.
             */
            api(libs.kotlinx.io.core)
            implementation(libs.kotlinx.io.bytestring)
            implementation(libs.kotlinx.atomicfu)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines)
            /*
             * ktor-network нужен ТОЛЬКО тестам: нативный loopback-сервер
             * поднимается через aSocket/SelectorManager. В main-коде обвязки
             * ktor нет — транспорт даёт потребитель.
             */
            implementation(libs.ktor.network)
        }
        jvmTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.bouncycastle.bcpkix)
        }
    }
}

detekt {
    config.setFrom(rootProject.file("config/detekt/detekt.yml"))
    buildUponDefaultConfig = false
    allRules = false
}

dokka {
    moduleName.set("tls-connector")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    /*
     * Предохранитель от зависших тестов: блокирующий `read` поток не
     * прерывается `withTimeout`, поэтому лимит ставится на уровне задачи.
     * Подробности — в core/build.gradle.kts.
     */
    timeout.set(Duration.ofMinutes(3))
    testLogging {
        events("passed", "failed", "skipped")
        showStandardStreams = true
        showExceptions = true
        showCauses = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStackTraces = true
    }
}

// ---------------------------------------------------------------------------
// Публикация: pw.binom:tls-connector. Ядро — pw.binom:tls (см. core).
// ---------------------------------------------------------------------------
mavenPublishing {
    publishToMavenCentral(automaticRelease = true)

    val inMemoryKey = findProperty("signingInMemoryKey") as String?
    val signingKeyId = findProperty("signing.gnupg.keyName") as String?
    if (inMemoryKey != null || signingKeyId != null) {
        signAllPublications()
    }

    coordinates(
        groupId = "pw.binom",
        artifactId = "tls-connector",
        version = version.toString(),
    )

    pom {
        name.set("pw.binom.tls:connector")
        description.set(
            "kotlinx-io adapter for pw.binom.tls: RawSource/RawSink bridge " +
                "with blocking read/write policy. Depends on the transport-free core.",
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
