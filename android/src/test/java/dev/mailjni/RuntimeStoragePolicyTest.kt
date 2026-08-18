package dev.mailjni

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertSame
import org.junit.Assert.fail
import org.junit.Test

class RuntimeStoragePolicyTest {
    @Test
    fun appPrivateLocalStorePathGuardAllowsJsonPathUnderRoot() {
        withTempDir { root ->
            val config = RuntimeConfig(
                localStorePath = File(root, "mail-store.json").path
            )

            assertSame(config, config.requireAppPrivateLocalStorePath(root))
        }
    }

    @Test
    fun appPrivateLocalStorePathGuardChecksNestedStorageConfig() {
        withTempDir { root ->
            val config = RuntimeConfig(
                storage = StorageConfig(
                    localStorePath = File(root, "nested-store.json").path,
                    localStoreBackend = LocalStoreBackend.Json
                )
            )

            assertSame(config, config.requireAppPrivateLocalStorePath(root))
        }
    }

    @Test
    fun appPrivateLocalStorePathGuardRejectsJsonPathOutsideRoot() {
        withTempDir { root ->
            withTempDir { external ->
                val config = RuntimeConfig(
                    localStorePath = File(external, "mail-store.json").path
                )

                try {
                    config.requireAppPrivateLocalStorePath(root)
                    fail("expected local store path outside app-private root to be rejected")
                } catch (error: IllegalArgumentException) {
                    // Expected.
                }
            }
        }
    }

    @Test
    fun appPrivateLocalStorePathGuardSkipsNonJsonBackends() {
        withTempDir { root ->
            withTempDir { external ->
                val config = RuntimeConfig(
                    localStorePath = File(external, "mail-store.db").path,
                    localStoreBackend = LocalStoreBackend.TursoEncrypted
                )

                assertSame(config, config.requireAppPrivateLocalStorePath(root))
            }
        }
    }

    private fun withTempDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("mail-jni-test").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }
}
