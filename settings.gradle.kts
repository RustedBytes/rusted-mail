pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "mail-jni"
include(":android")
include(":android-turso-store")
include(":android-turso-cloud")

project(":android-turso-store").projectDir = file("android/turso-store")
project(":android-turso-cloud").projectDir = file("android/turso-cloud")
