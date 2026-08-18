plugins {
    id("com.android.library")
}

android {
    namespace = "dev.mailjni.turso.cloud"
    compileSdk = 36

    defaultConfig {
        minSdk = 23
        aarMetadata {
            minCompileSdk = 36
        }
    }
}

dependencies {
    api(project(":android"))
    api("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
}
