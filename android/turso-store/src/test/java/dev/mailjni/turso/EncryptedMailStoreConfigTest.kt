package dev.mailjni.turso

import dev.mailjni.LocalStoreBackend
import dev.mailjni.RuntimeConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class EncryptedMailStoreConfigTest {
    @Test
    fun localEncryptedConfigMapsToRuntimeConfig() {
        val key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

        val runtime = RuntimeConfig().withTursoStore(
            EncryptedMailStoreConfig(
                path = "/tmp/mail.db",
                hexKey = key,
                cipher = TursoCipher.Aegis256
            )
        )

        assertEquals(LocalStoreBackend.TursoEncrypted, runtime.localStoreBackend)
        assertEquals("/tmp/mail.db", runtime.tursoStore?.path)
        assertEquals(key, runtime.tursoStore?.hexKey)
        assertEquals("aegis256", runtime.tursoStore?.cipher)
    }

    @Test
    fun invalidLocalKeyIsRejected() {
        expectIllegalArgument {
            EncryptedMailStoreConfig(
                path = "/tmp/mail.db",
                hexKey = "not-a-key"
            ).toRuntimeConfig()
        }
    }

    @Test
    fun cloudConfigRequiresRemoteEncryptionKey() {
        expectIllegalArgument {
            EncryptedMailStoreConfig(
                mode = EncryptedMailStoreMode.CloudSync,
                path = "/tmp/mail.db",
                cloud = TursoCloudStoreConfig(
                    remoteUrl = "https://example.turso.io",
                    authToken = "token",
                    remoteEncryptionKeyBase64 = ""
                )
            ).toRuntimeConfig()
        }
    }

    private fun expectIllegalArgument(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }
    }
}
