package dev.mailjni

import java.io.File

fun RuntimeConfig.requireAppPrivateLocalStorePath(vararg appPrivateRoots: File): RuntimeConfig {
    validateAppPrivateLocalStorePath(appPrivateRoots.asList())
    return this
}

fun RuntimeConfig.validateAppPrivateLocalStorePath(appPrivateRoots: List<File>) {
    val backend = storage?.localStoreBackend ?: localStoreBackend
    if (backend != LocalStoreBackend.Json) {
        return
    }

    val localPath = storage?.localStorePath ?: localStorePath ?: return
    require(appPrivateRoots.isNotEmpty()) {
        "app-private storage root is required when Json localStorePath is configured"
    }

    val storeFile = File(localPath).canonicalFile
    val allowed = appPrivateRoots
        .map { it.canonicalFile }
        .any { root -> storeFile.isDescendantOf(root) }

    require(allowed) {
        "Json localStorePath must be under an app-private storage root"
    }
}

private fun File.isDescendantOf(root: File): Boolean {
    var current: File? = this
    while (current != null) {
        if (current == root) {
            return this != root
        }
        current = current.parentFile
    }
    return false
}
