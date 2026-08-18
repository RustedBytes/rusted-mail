package dev.mailjni.turso

import dev.mailjni.LocalStoreBackend
import dev.mailjni.RuntimeConfig
import dev.mailjni.TursoCloudConfig
import dev.mailjni.TursoStoreConfig

enum class EncryptedMailStoreMode {
    LocalEncrypted,
    CloudSync,
    CloudRemote
}

enum class TursoCipher(val wireName: String) {
    Aegis256("aegis256"),
    Aegis256X2("aegis256x2"),
    Aegis128L("aegis128l"),
    Aegis128X2("aegis128x2"),
    Aegis128X4("aegis128x4"),
    Aes256Gcm("aes256gcm"),
    Aes128Gcm("aes128gcm")
}

enum class TursoRemoteCipher(val wireName: String) {
    Aes256Gcm("aes256gcm"),
    Aes128Gcm("aes128gcm"),
    ChaCha20Poly1305("chacha20poly1305"),
    Aegis128L("aegis128l"),
    Aegis128X2("aegis128x2"),
    Aegis128X4("aegis128x4"),
    Aegis256("aegis256"),
    Aegis256X2("aegis256x2"),
    Aegis256X4("aegis256x4")
}

data class EncryptedMailStoreConfig(
    val mode: EncryptedMailStoreMode = EncryptedMailStoreMode.LocalEncrypted,
    val path: String? = null,
    val hexKey: String? = null,
    val cipher: TursoCipher = TursoCipher.Aegis256,
    val cloud: TursoCloudStoreConfig? = null
) {
    fun validate() {
        when (mode) {
            EncryptedMailStoreMode.LocalEncrypted -> {
                require(!path.isNullOrBlank()) { "path is required for local encrypted stores" }
                requireValidHexKey(hexKey)
            }
            EncryptedMailStoreMode.CloudSync -> {
                require(!path.isNullOrBlank()) { "path is required for cloud sync stores" }
                requireCloud()
            }
            EncryptedMailStoreMode.CloudRemote -> {
                requireCloud()
            }
        }
    }

    fun toRuntimeConfig(base: RuntimeConfig = RuntimeConfig()): RuntimeConfig {
        validate()
        return base.copy(
            localStoreBackend = when (mode) {
                EncryptedMailStoreMode.LocalEncrypted -> LocalStoreBackend.TursoEncrypted
                EncryptedMailStoreMode.CloudSync -> LocalStoreBackend.TursoCloudSync
                EncryptedMailStoreMode.CloudRemote -> LocalStoreBackend.TursoCloudRemote
            },
            tursoStore = TursoStoreConfig(
                path = path,
                hexKey = hexKey,
                cipher = cipher.wireName,
                cloud = cloud?.toRuntimeConfig()
            )
        )
    }

    private fun requireCloud(): TursoCloudStoreConfig {
        val value = requireNotNull(cloud) { "cloud config is required" }
        require(value.remoteUrl.isNotBlank()) { "remoteUrl must not be blank" }
        require(value.authToken.isNotBlank()) { "authToken must not be blank" }
        require(!value.remoteEncryptionKeyBase64.isNullOrBlank()) {
            "remoteEncryptionKeyBase64 is required when credentials sync to Turso Cloud"
        }
        return value
    }
}

data class TursoCloudStoreConfig(
    val remoteUrl: String,
    val authToken: String,
    val remoteEncryptionKeyBase64: String,
    val remoteEncryptionCipher: TursoRemoteCipher = TursoRemoteCipher.Aes256Gcm,
    val bootstrapIfEmpty: Boolean = true
) {
    fun toRuntimeConfig(): TursoCloudConfig = TursoCloudConfig(
        remoteUrl = remoteUrl,
        authToken = authToken,
        remoteEncryptionKeyBase64 = remoteEncryptionKeyBase64,
        remoteEncryptionCipher = remoteEncryptionCipher.wireName,
        bootstrapIfEmpty = bootstrapIfEmpty
    )
}

fun RuntimeConfig.withTursoStore(config: EncryptedMailStoreConfig): RuntimeConfig =
    config.toRuntimeConfig(this)

private fun requireValidHexKey(value: String?) {
    require(!value.isNullOrBlank()) { "hexKey is required" }
    require(value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
        "hexKey must be 64 ASCII hex characters"
    }
}
