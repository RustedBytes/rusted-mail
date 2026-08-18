package dev.mailjni

import org.json.JSONObject

internal object MailJsonRuntimeAccountCodec {
    fun runtimeConfig(config: RuntimeConfig): String = JSONObject()
        .put("timeoutMs", config.timeoutMs)
        .put("maxAttachmentBytes", config.maxAttachmentBytes)
        .putOpt("logLevel", config.logLevel)
        .put("dnsServers", jsonStringArray(config.dnsServers))
        .putOpt("localStorePath", config.localStorePath)
        .put("localStoreBackend", localStoreBackendName(config.localStoreBackend))
        .putOpt("tursoStore", config.tursoStore?.let(::tursoStoreConfig))
        .put("cacheFetchedMessages", config.cacheFetchedMessages)
        .putOpt("network", config.network?.let(::networkConfig))
        .putOpt("security", config.security?.let(::securityConfig))
        .putOpt("storage", config.storage?.let(::storageConfig))
        .putOpt("limits", config.limits?.let(::limitsConfig))
        .putOpt("discovery", config.discovery?.let(::discoveryConfig))
        .putOpt("fetch", config.fetch?.let(::fetchBehaviorConfig))
        .putOpt("sending", config.sending?.let(::sendingConfig))
        .putOpt("cryptoDefaults", config.cryptoDefaults?.let(::cryptoDefaultsConfig))
        .putOpt("logging", config.logging?.let(::loggingConfig))
        .putOpt("auth", config.auth?.let(::authConfig))
        .toString()

    fun account(config: AccountConfig): String = JSONObject()
        .put("email", config.email)
        .put("username", config.username)
        .put("credential", jsonCredential(config.credential))
        .put("imap", jsonServer(config.imap))
        .putOpt("smtp", config.smtp?.let(::jsonServer))
        .toString()

    fun providerPreset(envelopeJson: String): ProviderPreset {
        val value = envelopeValue(envelopeJson)
        return ProviderPreset(
            provider = value.getString("provider"),
            domains = value.getJSONArray("domains").mapJsonStrings(),
            imap = jsonServerConfig(value.getJSONObject("imap")),
            smtp = jsonServerConfig(value.getJSONObject("smtp")),
            authNotes = value.getString("authNotes")
        )
    }

    fun providerDiscovery(envelopeJson: String): ProviderDiscovery {
        val value = envelopeValue(envelopeJson)
        return ProviderDiscovery(
            provider = value.getString("provider"),
            domains = value.getJSONArray("domains").mapJsonStrings(),
            imap = jsonServerConfig(value.getJSONObject("imap")),
            smtp = jsonServerConfig(value.getJSONObject("smtp")),
            authNotes = value.getString("authNotes"),
            source = enumJsonValue(value.getString("source"), "provider discovery source")
        )
    }

    private fun localStoreBackendName(value: LocalStoreBackend): String =
        when (value) {
            LocalStoreBackend.Json -> "json"
            LocalStoreBackend.TursoEncrypted -> "tursoEncrypted"
            LocalStoreBackend.TursoCloudSync -> "tursoCloudSync"
            LocalStoreBackend.TursoCloudRemote -> "tursoCloudRemote"
        }

    private fun networkConfig(config: NetworkConfig): JSONObject = JSONObject()
        .put("dnsServers", jsonStringArray(config.dnsServers))
        .putOpt("proxyUrl", config.proxyUrl)
        .putOpt("userAgent", config.userAgent)
        .putOpt("timeoutMs", config.timeoutMs)
        .putOpt("connectTimeoutMs", config.connectTimeoutMs)
        .putOpt("requestTimeoutMs", config.requestTimeoutMs)
        .put("allowedPorts", jsonIntArray(config.allowedPorts))
        .putOpt("allowPrivateNetworkTargets", config.allowPrivateNetworkTargets)
        .put("privateNetworkAllowlist", jsonStringArray(config.privateNetworkAllowlist))
        .putOpt("ipStrategy", config.ipStrategy?.name)

    private fun securityConfig(config: SecurityConfig): JSONObject = JSONObject()
        .put("allowInvalidCertificatesForTesting", config.allowInvalidCertificatesForTesting)
        .putOpt("allowPrivateNetworkTargets", config.allowPrivateNetworkTargets)
        .put("privateNetworkAllowlist", jsonStringArray(config.privateNetworkAllowlist))
        .put("allowedPorts", jsonIntArray(config.allowedPorts))
        .put("customTrustAnchorDerBase64", jsonStringArray(config.customTrustAnchorDerBase64))
        .put("certificatePinsSha256", jsonStringArray(config.certificatePinsSha256))
        .putOpt("minimumTlsVersion", config.minimumTlsVersion)
        .putOpt("sniOverride", config.sniOverride)

    private fun storageConfig(config: StorageConfig): JSONObject = JSONObject()
        .putOpt("localStorePath", config.localStorePath)
        .putOpt("localStoreBackend", config.localStoreBackend?.let(::localStoreBackendName))
        .putOpt("tursoStore", config.tursoStore?.let(::tursoStoreConfig))
        .putOpt("cacheFetchedMessages", config.cacheFetchedMessages)
        .putOpt("cacheRawMessages", config.cacheRawMessages)
        .putOpt("maxCacheBytes", config.maxCacheBytes)
        .putOpt("attachmentCacheBytes", config.attachmentCacheBytes)

    private fun limitsConfig(config: LimitsConfig): JSONObject = JSONObject()
        .putOpt("maxAttachmentBytes", config.maxAttachmentBytes)
        .putOpt("maxMessageBytes", config.maxMessageBytes)
        .putOpt("maxRequestBytes", config.maxRequestBytes)
        .putOpt("maxResponseBytes", config.maxResponseBytes)
        .putOpt("maxFetchLimit", config.maxFetchLimit)
        .putOpt("maxAttachmentChunkBytes", config.maxAttachmentChunkBytes)
        .putOpt("maxOfflineReplayOperations", config.maxOfflineReplayOperations)
        .putOpt("maxConcurrentOperations", config.maxConcurrentOperations)
        .putOpt("maxSessions", config.maxSessions)
        .putOpt("maxLocalUpsertMessages", config.maxLocalUpsertMessages)
        .putOpt("defaultLocalSearchLimit", config.defaultLocalSearchLimit)
        .putOpt("maxLocalSearchLimit", config.maxLocalSearchLimit)
        .putOpt("maxOfflinePayloadBytes", config.maxOfflinePayloadBytes)

    private fun discoveryConfig(config: DiscoveryConfig): JSONObject = JSONObject()
        .put("builtInPresets", config.builtInPresets)
        .put("thunderbirdAutoconfig", config.thunderbirdAutoconfig)
        .put("thunderbirdIspdb", config.thunderbirdIspdb)
        .put("dnsSrv", config.dnsSrv)
        .put("hostProbe", config.hostProbe)
        .putOpt("timeoutMs", config.timeoutMs)
        .putOpt("maxAutoconfigBytes", config.maxAutoconfigBytes)

    private fun fetchBehaviorConfig(config: FetchBehaviorConfig): JSONObject = JSONObject()
        .putOpt("defaultMailbox", config.defaultMailbox)
        .putOpt("includeRawByDefault", config.includeRawByDefault)
        .putOpt("includePreviewByDefault", config.includePreviewByDefault)
        .putOpt("markSeenByDefault", config.markSeenByDefault)
        .putOpt("attachmentChunkBytes", config.attachmentChunkBytes)
        .putOpt("summaryPreviewStrategy", config.summaryPreviewStrategy?.name)
        .putOpt("summaryPreviewBytes", config.summaryPreviewBytes)

    private fun sendingConfig(config: SendingConfig): JSONObject = JSONObject()
        .put(
            "allowedSmtpAuthMechanisms",
            jsonStringArray(config.allowedSmtpAuthMechanisms.map { it.name })
        )
        .putOpt("allowPasswordAuth", config.allowPasswordAuth)
        .putOpt("allowOauth", config.allowOauth)
        .putOpt("defaultSaveToSent", config.defaultSaveToSent)
        .putOpt("allowAttachmentPaths", config.allowAttachmentPaths)
        .putOpt("attachmentRoot", config.attachmentRoot)
        .putOpt("maxTotalMessageBytes", config.maxTotalMessageBytes)

    private fun cryptoDefaultsConfig(config: CryptoDefaultsConfig): JSONObject = JSONObject()
        .putOpt("requireSigned", config.requireSigned)
        .putOpt("requireValidSignature", config.requireValidSignature)
        .putOpt("requireTrustedSigner", config.requireTrustedSigner)
        .putOpt("tofu", config.tofu?.name)
        .putOpt("autocrypt", config.autocrypt?.name)
        .putOpt("wkd", config.wkd?.name)
        .putOpt("osCaImport", config.osCaImport?.name)
        .putOpt("revocation", config.revocation?.name)
        .putOpt("networkTimeoutMs", config.networkTimeoutMs)
        .putOpt("cacheTtlMs", config.cacheTtlMs)

    private fun loggingConfig(config: LoggingConfig): JSONObject = JSONObject()
        .putOpt("logLevel", config.logLevel)
        .putOpt("maxLogPayloadBytes", config.maxLogPayloadBytes)
        .putOpt("networkTrace", config.networkTrace)

    private fun authConfig(config: AuthConfig): JSONObject = JSONObject()
        .putOpt("oauthRefreshTimeoutMs", config.oauthRefreshTimeoutMs)
        .putOpt("allowPasswordAuth", config.allowPasswordAuth)
        .putOpt("allowOauth", config.allowOauth)

    private fun tursoStoreConfig(config: TursoStoreConfig): JSONObject = JSONObject()
        .putOpt("path", config.path)
        .putOpt("hexKey", config.hexKey)
        .put("cipher", config.cipher)
        .putOpt("cloud", config.cloud?.let(::tursoCloudConfig))

    private fun tursoCloudConfig(config: TursoCloudConfig): JSONObject = JSONObject()
        .put("remoteUrl", config.remoteUrl)
        .put("authToken", config.authToken)
        .putOpt("remoteEncryptionKeyBase64", config.remoteEncryptionKeyBase64)
        .put("remoteEncryptionCipher", config.remoteEncryptionCipher)
        .put("bootstrapIfEmpty", config.bootstrapIfEmpty)
}
