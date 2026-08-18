plugins {
    id("com.android.library") version "9.2.0" apply false
}

tasks.register("checkNoRawNativeClientAccess") {
    group = "verification"
    description = "Forbids raw MailClient/JmapClient opens outside the manager layer."

    doLast {
        val allowedManagerDir = projectDir.resolve("android/src/main/java/dev/mailjni/manager").canonicalFile
        val forbiddenCalls = listOf("MailClient.open(", "JmapClient.open(")
        val violations = fileTree(projectDir) {
            include("**/*.kt")
            exclude("**/build/**")
            exclude("**/src/test/**")
            exclude("**/src/androidTest/**")
            exclude(".gradle/**")
            exclude(".kotlin/**")
        }.files.flatMap { file ->
            val canonical = file.canonicalFile
            if (canonical.path.startsWith(allowedManagerDir.path)) {
                emptyList()
            } else {
                file.readLines().mapIndexedNotNull { index, line ->
                    val call = forbiddenCalls.firstOrNull { it in line }
                    if (call == null) null else "${file.relativeTo(projectDir)}:${index + 1}: forbidden $call"
                }
            }
        }

        if (violations.isNotEmpty()) {
            throw GradleException(violations.joinToString(separator = "\n"))
        }
    }
}

tasks.register<Exec>("buildAndroidNativeLibs") {
    group = "build"
    description = "Builds Android JNI libraries required by the Android app and AAR."
    commandLine("bash", "scripts/build-android.sh")
}
