package dev.mailjni.turso

import dev.mailjni.Credential
import dev.mailjni.MailStoreClient
import dev.mailjni.ServerConfig
import dev.mailjni.StoreSyncStats
import dev.mailjni.TlsMode
import dev.mailjni.manager.MailAccountProfile
import dev.mailjni.manager.MailAccountRepository
import dev.mailjni.manager.MailCredentialProvider
import dev.mailjni.manager.MailProtocolConfig
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject

class EncryptedMailAccountStore : MailAccountRepository, MailCredentialProvider {
    private val accounts = MutableStateFlow<List<MailAccountProfile>>(emptyList())

    override fun observeAccounts(): Flow<List<MailAccountProfile>> = accounts

    suspend fun refresh() {
        accounts.value = parseAccountList(MailStoreClient.listAccountsJson())
    }

    override suspend fun getAccount(accountId: String): MailAccountProfile? =
        runCatching { parseAccountRecord(MailStoreClient.getAccountJson(accountId)).profile }
            .getOrNull()
            ?.also { upsertCached(it) }

    override suspend fun upsertAccount(profile: MailAccountProfile) {
        val existingCredential = runCatching { credentialFor(profile.id) }.getOrNull()
            ?: throw IllegalArgumentException(
                "Use upsertAccount(profile, credential) for first-time encrypted account inserts"
            )
        upsertAccount(profile, existingCredential)
    }

    suspend fun upsertAccount(profile: MailAccountProfile, credential: Credential) {
        MailStoreClient.upsertAccount(
            JSONObject()
                .put("profile", profileJson(profile))
                .put("credential", credentialJson(credential))
                .toString()
        )
        upsertCached(profile)
    }

    override suspend fun deleteAccount(accountId: String) {
        MailStoreClient.deleteAccount(accountId)
        accounts.value = accounts.value.filterNot { it.id == accountId }
    }

    override suspend fun credentialFor(accountId: String): Credential =
        credential(JSONObject(MailStoreClient.credentialJson(accountId)))

    override suspend fun refreshOAuthToken(accountId: String): String? = null

    suspend fun updateCredential(accountId: String, credential: Credential) {
        MailStoreClient.updateCredential(accountId, credentialJson(credential).toString())
    }

    suspend fun syncPush(): StoreSyncStats = MailStoreClient.syncPush()

    suspend fun syncPull(): StoreSyncStats {
        val result = MailStoreClient.syncPull()
        refresh()
        return result
    }

    suspend fun syncCheckpoint(): StoreSyncStats = MailStoreClient.syncCheckpoint()

    private fun upsertCached(profile: MailAccountProfile) {
        accounts.value = accounts.value.filterNot { it.id == profile.id } + profile
    }
}

private data class AccountRecord(
    val profile: MailAccountProfile,
    val credential: Credential?
)

private fun parseAccountList(json: String): List<MailAccountProfile> {
    val array = JSONArray(json)
    return (0 until array.length())
        .map { parseAccountRecord(array.getJSONObject(it)).profile }
}

private fun parseAccountRecord(json: String): AccountRecord =
    parseAccountRecord(JSONObject(json))

private fun parseAccountRecord(value: JSONObject): AccountRecord = AccountRecord(
    profile = profile(value.getJSONObject("profile")),
    credential = value.optJSONObject("credential")?.let(::credential)
)

private fun profile(value: JSONObject): MailAccountProfile = MailAccountProfile(
    id = value.getString("id"),
    email = value.getString("email"),
    displayName = value.optStringOrNull("displayName"),
    protocol = protocol(value.getJSONObject("protocol")),
    localStorePath = value.optStringOrNull("localStorePath")
)

private fun profileJson(profile: MailAccountProfile): JSONObject = JSONObject()
    .put("id", profile.id)
    .put("email", profile.email)
    .putOpt("displayName", profile.displayName)
    .put("protocol", protocolJson(profile.protocol))
    .putOpt("localStorePath", profile.localStorePath)

private fun protocol(value: JSONObject): MailProtocolConfig =
    when (value.getString("type")) {
        "imapSmtp" -> MailProtocolConfig.ImapSmtp(
            username = value.getString("username"),
            imap = server(value.getJSONObject("imap")),
            smtp = value.optJSONObject("smtp")?.let(::server)
        )
        "jmap" -> MailProtocolConfig.Jmap(
            url = value.getString("url"),
            username = value.optStringOrNull("username"),
            trustedHosts = value.optJSONArray("trustedHosts").orEmpty().mapStrings(),
            defaultAccountId = value.optStringOrNull("defaultAccountId")
        )
        else -> error("unsupported protocol type: ${value.getString("type")}")
    }

private fun protocolJson(config: MailProtocolConfig): JSONObject =
    when (config) {
        is MailProtocolConfig.ImapSmtp -> JSONObject()
            .put("type", "imapSmtp")
            .put("username", config.username)
            .put("imap", serverJson(config.imap))
            .putOpt("smtp", config.smtp?.let(::serverJson))
        is MailProtocolConfig.Jmap -> JSONObject()
            .put("type", "jmap")
            .put("url", config.url)
            .putOpt("username", config.username)
            .put("trustedHosts", JSONArray(config.trustedHosts))
            .putOpt("defaultAccountId", config.defaultAccountId)
    }

private fun credential(value: JSONObject): Credential =
    when (value.getString("type")) {
        "password" -> Credential.Password(value.getString("secret"))
        "oauth" -> Credential.OAuth(value.getString("accessToken"))
        else -> error("unsupported credential type: ${value.getString("type")}")
    }

private fun credentialJson(credential: Credential): JSONObject =
    when (credential) {
        is Credential.Password -> JSONObject()
            .put("type", "password")
            .put("secret", credential.secret)
        is Credential.OAuth -> JSONObject()
            .put("type", "oauth")
            .put("accessToken", credential.accessToken)
    }

private fun server(value: JSONObject): ServerConfig = ServerConfig(
    host = value.getString("host"),
    port = value.getInt("port"),
    tls = enumValueOf(value.optString("tls", TlsMode.Tls.name)),
    timeoutMs = value.optLong("timeoutMs", 30_000)
)

private fun serverJson(config: ServerConfig): JSONObject = JSONObject()
    .put("host", config.host)
    .put("port", config.port)
    .put("tls", config.tls.name)
    .put("timeoutMs", config.timeoutMs)

private fun JSONArray?.orEmpty(): JSONArray = this ?: JSONArray()

private fun JSONArray.mapStrings(): List<String> =
    (0 until length()).map { getString(it) }

private fun JSONObject.optStringOrNull(name: String): String? =
    if (isNull(name)) null else optString(name)
