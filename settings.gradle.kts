pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "tls"

/*
 * Два модуля, граница — по зависимостям:
 *
 *   :core      чистый TLS, байты внутрь и наружу. Ни kotlinx-io, ни сокетов.
 *   :connector обвязка над RawSource/RawSink. Зависит от :core.
 *
 * См. MODULES.md в корне — зачем разделено и что где лежит.
 */
include(":core")
include(":connector")
