package dev.mailjni

data class RuntimeConfig(
    val timeoutMs: Long = 30_000,
    val maxAttachmentBytes: Int = 25 * 1024 * 1024,
    val logLevel: String? = null,
    val dnsServers: List<String> = emptyList(),
    val localStorePath: String? = null,
    val localStoreBackend: LocalStoreBackend = LocalStoreBackend.Json,
    val tursoStore: TursoStoreConfig? = null,
    val cacheFetchedMessages: Boolean = true,
    val network: NetworkConfig? = null,
    val security: SecurityConfig? = null,
    val storage: StorageConfig? = null,
    val limits: LimitsConfig? = null,
    val discovery: DiscoveryConfig? = null,
    val fetch: FetchBehaviorConfig? = null,
    val sending: SendingConfig? = null,
    val cryptoDefaults: CryptoDefaultsConfig? = null,
    val logging: LoggingConfig? = null,
    val auth: AuthConfig? = null
)

data class NetworkConfig(
    val dnsServers: List<String> = emptyList(),
    val proxyUrl: String? = null,
    val userAgent: String? = null,
    val timeoutMs: Long? = null,
    val connectTimeoutMs: Long? = null,
    val requestTimeoutMs: Long? = null,
    val allowedPorts: List<Int> = emptyList(),
    val allowPrivateNetworkTargets: Boolean? = null,
    val privateNetworkAllowlist: List<String> = emptyList(),
    val ipStrategy: IpStrategy? = null
)

enum class IpStrategy {
    SYSTEM,
    IPV4_ONLY,
    IPV6_ONLY,
    IPV4_AND_IPV6,
    IPV6_AND_IPV4
}

data class SecurityConfig(
    val allowInvalidCertificatesForTesting: Boolean = false,
    val allowPrivateNetworkTargets: Boolean? = null,
    val privateNetworkAllowlist: List<String> = emptyList(),
    val allowedPorts: List<Int> = emptyList(),
    val customTrustAnchorDerBase64: List<String> = emptyList(),
    val certificatePinsSha256: List<String> = emptyList(),
    val minimumTlsVersion: String? = null,
    val sniOverride: String? = null
)

data class StorageConfig(
    val localStorePath: String? = null,
    val localStoreBackend: LocalStoreBackend? = null,
    val tursoStore: TursoStoreConfig? = null,
    val cacheFetchedMessages: Boolean? = null,
    val cacheRawMessages: Boolean? = null,
    val maxCacheBytes: Long? = null,
    val attachmentCacheBytes: Long? = null
)

data class LimitsConfig(
    val maxAttachmentBytes: Long? = null,
    val maxMessageBytes: Long? = null,
    val maxRequestBytes: Long? = null,
    val maxResponseBytes: Long? = null,
    val maxFetchLimit: Int? = null,
    val maxAttachmentChunkBytes: Long? = null,
    val maxOfflineReplayOperations: Int? = null,
    val maxConcurrentOperations: Int? = null,
    val maxSessions: Int? = null,
    val maxLocalUpsertMessages: Int? = null,
    val defaultLocalSearchLimit: Int? = null,
    val maxLocalSearchLimit: Int? = null,
    val maxOfflinePayloadBytes: Long? = null
)

data class DiscoveryConfig(
    val builtInPresets: Boolean = true,
    val thunderbirdAutoconfig: Boolean = true,
    val thunderbirdIspdb: Boolean = true,
    val dnsSrv: Boolean = true,
    val hostProbe: Boolean = true,
    val timeoutMs: Long? = null,
    val maxAutoconfigBytes: Long? = null
)

data class FetchBehaviorConfig(
    val defaultMailbox: String? = null,
    val includeRawByDefault: Boolean? = null,
    val includePreviewByDefault: Boolean? = null,
    val markSeenByDefault: Boolean? = null,
    val attachmentChunkBytes: Long? = null,
    val summaryPreviewStrategy: SummaryPreviewStrategy? = null,
    val summaryPreviewBytes: Long? = null
)

enum class SummaryPreviewStrategy {
    BOUNDED,
    FULL_BODY,
    HEADER_ONLY
}

data class SendingConfig(
    val allowedSmtpAuthMechanisms: List<SmtpAuthMechanism> = emptyList(),
    val allowPasswordAuth: Boolean? = null,
    val allowOauth: Boolean? = null,
    val defaultSaveToSent: Boolean? = null,
    val allowAttachmentPaths: Boolean? = null,
    val attachmentRoot: String? = null,
    val maxTotalMessageBytes: Long? = null
)

enum class SmtpAuthMechanism {
    PLAIN,
    LOGIN,
    XOAUTH2
}

data class CryptoDefaultsConfig(
    val requireSigned: Boolean? = null,
    val requireValidSignature: Boolean? = null,
    val requireTrustedSigner: Boolean? = null,
    val tofu: CryptoTrustDiscoveryMode? = null,
    val autocrypt: CryptoTrustDiscoveryMode? = null,
    val wkd: CryptoTrustDiscoveryMode? = null,
    val osCaImport: CryptoTrustDiscoveryMode? = null,
    val revocation: CryptoRevocationMode? = null,
    val networkTimeoutMs: Long? = null,
    val cacheTtlMs: Long? = null
)

data class LoggingConfig(
    val logLevel: String? = null,
    val maxLogPayloadBytes: Long? = null,
    val networkTrace: Boolean? = null
)

data class AuthConfig(
    val oauthRefreshTimeoutMs: Long? = null,
    val allowPasswordAuth: Boolean? = null,
    val allowOauth: Boolean? = null
)

enum class LocalStoreBackend {
    Json,
    TursoEncrypted,
    TursoCloudSync,
    TursoCloudRemote
}

data class TursoStoreConfig(
    val path: String? = null,
    val hexKey: String? = null,
    val cipher: String = "aegis256",
    val cloud: TursoCloudConfig? = null
)

data class TursoCloudConfig(
    val remoteUrl: String,
    val authToken: String,
    val remoteEncryptionKeyBase64: String? = null,
    val remoteEncryptionCipher: String = "aes256gcm",
    val bootstrapIfEmpty: Boolean = true
)

data class StoreSyncStats(
    val available: Boolean,
    val pushed: Boolean? = null,
    val pulled: Boolean? = null,
    val checkpointed: Boolean? = null,
    val message: String? = null
)

data class AccountConfig(
    val email: String,
    val username: String,
    val credential: Credential,
    val imap: ServerConfig,
    val smtp: ServerConfig? = null
)

data class ServerConfig(
    val host: String,
    val port: Int,
    val tls: TlsMode = TlsMode.Tls,
    val timeoutMs: Long = 30_000
)

data class ProviderPreset(
    val provider: String,
    val domains: List<String>,
    val imap: ServerConfig,
    val smtp: ServerConfig,
    val authNotes: String
)

data class ProviderDiscovery(
    val provider: String,
    val domains: List<String>,
    val imap: ServerConfig,
    val smtp: ServerConfig,
    val authNotes: String,
    val source: ProviderDiscoverySource
)

enum class ProviderDiscoverySource {
    BUILT_IN_PRESET,
    THUNDERBIRD_AUTOCONFIG,
    THUNDERBIRD_ISPDB,
    DNS_SRV,
    HOST_PROBE
}

enum class TlsMode {
    Tls,
    StartTls
}

sealed interface Credential {
    data class Password(val secret: String) : Credential
    data class OAuth(val accessToken: String) : Credential
}
