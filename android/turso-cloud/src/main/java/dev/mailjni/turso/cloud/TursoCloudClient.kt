package dev.mailjni.turso.cloud

import dev.mailjni.TursoCloudNativeClient
import org.json.JSONArray
import org.json.JSONObject

const val TURSO_CLOUD_DEFAULT_BASE_URL: String = "https://api.turso.tech/v1/"

data class TursoCloudApiConfig(
    val token: String,
    val org: String? = null,
    val orgId: String? = null,
    val baseUrl: String = TURSO_CLOUD_DEFAULT_BASE_URL
) {
    init {
        require(token.isNotBlank()) { "token is required" }
        require(!org.isNullOrBlank() || !orgId.isNullOrBlank()) {
            "org or orgId is required"
        }
    }
}

class TursoCloudClient(config: TursoCloudApiConfig) {
    private val requests = TursoCloudRequestExecutor(config)

    val apiTokens: TursoApiTokenClient = TursoApiTokenClient(requests)
    val organizations: TursoOrganizationClient = TursoOrganizationClient(requests)
    val locations: TursoLocationClient = TursoLocationClient(requests)
    val groups: TursoGroupClient = TursoGroupClient(requests)
    val databases: TursoDatabaseClient = TursoDatabaseClient(requests)
}

data class TursoApiToken(val id: String, val name: String)
data class TursoApiTokenWithJwt(val id: String, val name: String, val token: String)
data class TursoRevokedApiToken(val token: String)
data class TursoApiTokenValidation(val valid: Boolean, val expiry: Long)

class TursoApiTokenClient internal constructor(private val requests: TursoCloudRequestExecutor) {
    suspend fun list(): List<TursoApiToken> =
        requests.request("apiTokens.list").array("tokens").mapObjects(::apiToken)

    suspend fun create(name: String): TursoApiTokenWithJwt =
        apiTokenWithJwt(requests.request("apiTokens.create", params = jsonObject("name" to name)))

    suspend fun revoke(name: String): TursoRevokedApiToken =
        TursoRevokedApiToken(
            requests.request("apiTokens.revoke", params = jsonObject("name" to name)).getString("token")
        )

    suspend fun validate(token: String): TursoApiTokenValidation {
        val response = requests.request("apiTokens.validate", params = jsonObject("token" to token))
        val expiry = response.optLong("exp", -1)
        val nowSeconds = System.currentTimeMillis() / 1000
        return TursoApiTokenValidation(valid = expiry != -1L && expiry > nowSeconds, expiry = expiry)
    }
}

data class TursoOrganization(
    val name: String,
    val slug: String,
    val type: String,
    val overages: Boolean,
    val blockedReads: Boolean,
    val blockedWrites: Boolean
)

data class TursoOrganizationMember(val role: String, val username: String, val email: String)
data class TursoOrganizationInvite(
    val id: Long,
    val email: String,
    val role: String,
    val token: String,
    val createdAt: String
)
data class TursoOrganizationInviteCreated(
    val email: String,
    val role: String,
    val organization: String,
    val token: String
)
data class TursoInvoice(
    val invoiceNumber: String,
    val amountDue: String,
    val dueDate: String,
    val paidAt: String?,
    val paymentFailedAt: String?,
    val invoicePdf: String
)

class TursoOrganizationClient internal constructor(private val requests: TursoCloudRequestExecutor) {
    suspend fun list(): List<TursoOrganization> =
        requests.request("organizations.list").array("organizations").mapObjects(::organization)

    suspend fun update(overages: Boolean): TursoOrganization =
        organization(
            requests.request("organizations.update", body = jsonObject("overages" to overages))
                .getJSONObject("organization")
        )

    suspend fun delete() {
        requests.request("organizations.delete")
    }

    suspend fun members(): List<TursoOrganizationMember> =
        requests.request("organizations.members").array("members").mapObjects(::organizationMember)

    suspend fun addMember(username: String, role: String = "member"): TursoOrganizationMember {
        val params = jsonObject("username" to username, "role" to role)
        return organizationMember(requests.request("organizations.addMember", params = params))
    }

    suspend fun removeMember(username: String): String =
        requests.request("organizations.removeMember", params = jsonObject("username" to username)).getString("member")

    suspend fun listInvites(): List<TursoOrganizationInvite> =
        requests.request("organizations.listInvites").array("invites").mapObjects(::organizationInvite)

    suspend fun inviteUser(email: String, role: String = "member"): TursoOrganizationInviteCreated {
        val params = jsonObject("email" to email, "role" to role)
        return organizationInviteCreated(
            requests.request("organizations.inviteUser", params = params).getJSONObject("invited")
        )
    }

    suspend fun deleteInvite(email: String) {
        requests.request("organizations.deleteInvite", params = jsonObject("email" to email))
    }

    suspend fun invoices(): List<TursoInvoice> =
        requests.request("organizations.invoices").array("invoices").mapObjects(::invoice)
}

data class TursoLocation(val code: String, val description: String)
data class TursoClosestLocation(val server: String, val client: String)

class TursoLocationClient internal constructor(private val requests: TursoCloudRequestExecutor) {
    suspend fun list(): List<TursoLocation> {
        val locations = requests.request("locations.list").getJSONObject("locations")
        return locations.keys().asSequence().map { code ->
            TursoLocation(code = code, description = locations.getString(code))
        }.toList()
    }

    suspend fun closest(): TursoClosestLocation {
        val response = requests.request("locations.closest")
        return TursoClosestLocation(
            server = response.getString("server"),
            client = response.getString("client")
        )
    }
}

data class TursoGroup(val locations: List<String>, val name: String, val primary: String)
data class TursoGroupToken(val jwt: String)

data class TursoGroupCreateOptions(
    val extensions: List<String>? = null,
    val allExtensions: Boolean = false
)

class TursoGroupClient internal constructor(private val requests: TursoCloudRequestExecutor) {
    suspend fun list(): List<TursoGroup> =
        requests.request("groups.list").array("groups").mapObjects(::group)

    suspend fun get(name: String): TursoGroup =
        group(requests.request("groups.get", params = jsonObject("name" to name)).getJSONObject("group"))

    suspend fun create(
        name: String,
        location: String,
        options: TursoGroupCreateOptions = TursoGroupCreateOptions()
    ): TursoGroup {
        val body = jsonObject("name" to name, "location" to location)
        when {
            options.allExtensions -> body.put("extensions", "all")
            options.extensions != null -> body.put("extensions", JSONArray(options.extensions))
        }
        return group(requests.request("groups.create", body = body).getJSONObject("group"))
    }

    suspend fun delete(name: String): TursoGroup =
        group(requests.request("groups.delete", params = jsonObject("name" to name)).getJSONObject("group"))

    suspend fun addLocation(name: String, location: String) {
        requests.request("groups.addLocation", params = jsonObject("name" to name, "location" to location))
    }

    suspend fun removeLocation(name: String, location: String) {
        requests.request("groups.removeLocation", params = jsonObject("name" to name, "location" to location))
    }

    suspend fun createToken(
        name: String,
        options: TursoTokenCreateOptions = TursoTokenCreateOptions()
    ): TursoGroupToken {
        val response = requests.request(
            "groups.createToken",
            params = tokenParams(name, options),
            body = tokenBody(options)
        )
        return TursoGroupToken(response.getString("jwt"))
    }

    suspend fun rotateTokens(name: String) {
        requests.request("groups.rotateTokens", params = jsonObject("name" to name))
    }
}

enum class TursoTokenAuthorization(val apiValue: String) {
    ReadOnly("read-only"),
    FullAccess("full-access")
}

data class TursoTokenCreateOptions(
    val expiration: String? = null,
    val authorization: TursoTokenAuthorization? = null,
    val readAttachDatabases: List<String> = emptyList()
)

data class TursoRemoteEncryption(
    val encryptionKey: String,
    val encryptionCipher: String = "aes256gcm"
)

data class TursoDatabaseSeed(
    val type: String,
    val name: String? = null,
    val url: String? = null,
    val timestamp: String? = null
)

data class TursoDatabaseCreateOptions(
    val image: String? = null,
    val group: String? = null,
    val groupId: String? = null,
    val seed: TursoDatabaseSeed? = null,
    val sizeLimit: String? = null,
    val remoteEncryption: TursoRemoteEncryption? = null,
    val useTursoDb: Boolean? = null,
    val schema: String? = null,
    val isSchema: Boolean? = null
) {
    init {
        require(group == null || groupId == null) { "group and groupId cannot both be provided" }
        require(schema == null || isSchema == null) { "schema and isSchema cannot both be provided" }
        seed?.let {
            require(it.type != "database" || !it.name.isNullOrBlank()) {
                "seed name is required when seed type is database"
            }
            require(it.type != "dump" || !it.url.isNullOrBlank()) {
                "seed url is required when seed type is dump"
            }
        }
    }
}

data class TursoDatabaseListOptions(
    val schema: String? = null,
    val group: String? = null,
    val type: String? = null
)

data class TursoDatabase(
    val name: String,
    val id: String,
    val hostname: String,
    val regions: List<String>,
    val primaryRegion: String?,
    val type: String?,
    val databaseType: String?,
    val version: String?,
    val group: String?,
    val sleeping: Boolean,
    val archived: Boolean,
    val allowAttach: Boolean,
    val blockReads: Boolean,
    val blockWrites: Boolean,
    val schema: String?,
    val isSchema: Boolean
)

data class TursoCreatedDatabase(val name: String, val id: String, val hostname: String)
data class TursoDeletedDatabase(val database: String)
data class TursoDatabaseToken(val jwt: String)
data class TursoDatabaseInstance(
    val uuid: String,
    val name: String,
    val type: String,
    val region: String,
    val hostname: String
)
data class TursoDatabaseUsageDetail(
    val rowsRead: Long,
    val rowsWritten: Long,
    val storageBytes: Long
)
data class TursoDatabaseInstanceUsage(
    val uuid: String,
    val usage: TursoDatabaseUsageDetail
)
data class TursoDatabaseUsage(
    val uuid: String,
    val instances: List<TursoDatabaseInstanceUsage>,
    val usage: TursoDatabaseUsageDetail
)

class TursoDatabaseClient internal constructor(private val requests: TursoCloudRequestExecutor) {
    suspend fun list(options: TursoDatabaseListOptions = TursoDatabaseListOptions()): List<TursoDatabase> =
        requests.request(
            "databases.list",
            params = jsonObject("schema" to options.schema, "group" to options.group, "type" to options.type)
        ).array("databases").mapObjects(::database)

    suspend fun get(name: String): TursoDatabase =
        database(requests.request("databases.get", params = jsonObject("name" to name)).getJSONObject("database"))

    suspend fun create(
        name: String,
        options: TursoDatabaseCreateOptions = TursoDatabaseCreateOptions()
    ): TursoCreatedDatabase =
        createdDatabase(
            requests.request("databases.create", body = databaseCreateBody(name, options))
                .getJSONObject("database")
        )

    suspend fun updateVersion(name: String) {
        requests.request("databases.updateVersion", params = jsonObject("name" to name))
    }

    suspend fun delete(name: String): TursoDeletedDatabase =
        TursoDeletedDatabase(
            requests.request("databases.delete", params = jsonObject("name" to name)).getString("database")
        )

    suspend fun listInstances(name: String): List<TursoDatabaseInstance> =
        requests.request("databases.listInstances", params = jsonObject("name" to name))
            .array("instances")
            .mapObjects(::databaseInstance)

    suspend fun getInstance(name: String, instance: String): TursoDatabaseInstance =
        databaseInstance(
            requests.request("databases.getInstance", params = jsonObject("name" to name, "instance" to instance))
                .getJSONObject("instance")
        )

    suspend fun createToken(
        name: String,
        options: TursoTokenCreateOptions = TursoTokenCreateOptions()
    ): TursoDatabaseToken {
        val response = requests.request(
            "databases.createToken",
            params = tokenParams(name, options),
            body = tokenBody(options)
        )
        return TursoDatabaseToken(response.getString("jwt"))
    }

    suspend fun rotateTokens(name: String) {
        requests.request("databases.rotateTokens", params = jsonObject("name" to name))
    }

    suspend fun usage(name: String, from: String? = null, to: String? = null): TursoDatabaseUsage =
        databaseUsage(
            requests.request("databases.usage", params = jsonObject("name" to name, "from" to from, "to" to to))
                .getJSONObject("database")
        )
}

internal class TursoCloudRequestExecutor(private val config: TursoCloudApiConfig) {
    suspend fun request(
        operation: String,
        params: JSONObject = JSONObject(),
        body: JSONObject? = null
    ): JSONObject {
        val envelope = JSONObject()
            .put("operation", operation)
            .put("params", params)
            .putOpt("body", body)
        return JSONObject(TursoCloudNativeClient.request(TursoCloudJson.config(config), envelope.toString()))
    }
}

private object TursoCloudJson {
    fun config(config: TursoCloudApiConfig): String = JSONObject()
        .put("token", config.token)
        .putOpt("org", config.org)
        .putOpt("orgId", config.orgId)
        .put("baseUrl", config.baseUrl)
        .toString()
}

private fun databaseCreateBody(name: String, options: TursoDatabaseCreateOptions): JSONObject {
    val body = jsonObject(
        "name" to name,
        "image" to options.image,
        "group" to options.group,
        "size_limit" to options.sizeLimit,
        "schema" to options.schema,
        "is_schema" to options.isSchema
    )
    options.groupId?.let { body.put("group_id", it) }
    options.useTursoDb?.let { body.put("use_tursodb", it) }
    options.seed?.let { seed ->
        body.put(
            "seed",
            jsonObject(
                "type" to seed.type,
                "name" to seed.name,
                "url" to seed.url,
                "timestamp" to seed.timestamp
            )
        )
    }
    options.remoteEncryption?.let { encryption ->
        body.put(
            "remote_encryption",
            jsonObject(
                "encryption_key" to encryption.encryptionKey,
                "encryption_cipher" to encryption.encryptionCipher
            )
        )
    }
    return body
}

private fun tokenParams(name: String, options: TursoTokenCreateOptions): JSONObject =
    jsonObject(
        "name" to name,
        "expiration" to options.expiration,
        "authorization" to options.authorization?.apiValue
    )

private fun tokenBody(options: TursoTokenCreateOptions): JSONObject =
    jsonObject(
        "permissions" to jsonObject(
            "read_attach" to jsonObject(
                "databases" to JSONArray(options.readAttachDatabases)
            )
        )
    )

private fun jsonObject(vararg pairs: Pair<String, Any?>): JSONObject {
    val value = JSONObject()
    pairs.forEach { (key, item) -> value.putOpt(key, item) }
    return value
}

private fun apiToken(value: JSONObject): TursoApiToken =
    TursoApiToken(id = value.getString("id"), name = value.getString("name"))

private fun apiTokenWithJwt(value: JSONObject): TursoApiTokenWithJwt =
    TursoApiTokenWithJwt(
        id = value.getString("id"),
        name = value.getString("name"),
        token = value.getString("token")
    )

private fun organization(value: JSONObject): TursoOrganization =
    TursoOrganization(
        name = value.getString("name"),
        slug = value.getString("slug"),
        type = value.getString("type"),
        overages = value.getBoolean("overages"),
        blockedReads = value.getBoolean("blocked_reads"),
        blockedWrites = value.getBoolean("blocked_writes")
    )

private fun organizationMember(value: JSONObject): TursoOrganizationMember =
    TursoOrganizationMember(
        role = value.getString("role"),
        username = value.optStringOrNull("username") ?: value.optStringOrNull("member").orEmpty(),
        email = value.optStringOrNull("email").orEmpty()
    )

private fun organizationInvite(value: JSONObject): TursoOrganizationInvite =
    TursoOrganizationInvite(
        id = value.getLong("id"),
        email = value.getString("email"),
        role = value.getString("role"),
        token = value.getString("token"),
        createdAt = value.getString("created_at")
    )

private fun organizationInviteCreated(value: JSONObject): TursoOrganizationInviteCreated =
    TursoOrganizationInviteCreated(
        email = value.getString("email"),
        role = value.getString("role"),
        organization = value.getString("organization"),
        token = value.getString("token")
    )

private fun invoice(value: JSONObject): TursoInvoice =
    TursoInvoice(
        invoiceNumber = value.getString("invoice_number"),
        amountDue = value.getString("amount_due"),
        dueDate = value.getString("due_date"),
        paidAt = value.optStringOrNull("paid_at"),
        paymentFailedAt = value.optStringOrNull("payment_failed_at"),
        invoicePdf = value.getString("invoice_pdf")
    )

private fun group(value: JSONObject): TursoGroup =
    TursoGroup(
        locations = value.array("locations").stringList(),
        name = value.getString("name"),
        primary = value.getString("primary")
    )

private fun database(value: JSONObject): TursoDatabase =
    TursoDatabase(
        name = value.optStringOrNull("Name") ?: value.getString("name"),
        id = value.optStringOrNull("DbId") ?: value.getString("id"),
        hostname = value.optStringOrNull("Hostname") ?: value.getString("hostname"),
        regions = value.optJSONArray("regions")?.stringList().orEmpty(),
        primaryRegion = value.optStringOrNull("primaryRegion"),
        type = value.optStringOrNull("type"),
        databaseType = value.optStringOrNull("database_type"),
        version = value.optStringOrNull("version"),
        group = value.optStringOrNull("group"),
        sleeping = value.optBoolean("sleeping", false),
        archived = value.optBoolean("archived", false),
        allowAttach = value.optBoolean("allow_attach", false),
        blockReads = value.optBoolean("block_reads", false),
        blockWrites = value.optBoolean("block_writes", false),
        schema = value.optStringOrNull("schema"),
        isSchema = value.optBoolean("is_schema", false)
    )

private fun createdDatabase(value: JSONObject): TursoCreatedDatabase =
    TursoCreatedDatabase(
        name = value.optStringOrNull("Name") ?: value.getString("name"),
        id = value.optStringOrNull("DbId") ?: value.getString("id"),
        hostname = value.optStringOrNull("Hostname") ?: value.getString("hostname")
    )

private fun databaseInstance(value: JSONObject): TursoDatabaseInstance =
    TursoDatabaseInstance(
        uuid = value.getString("uuid"),
        name = value.getString("name"),
        type = value.getString("type"),
        region = value.getString("region"),
        hostname = value.getString("hostname")
    )

private fun databaseUsage(value: JSONObject): TursoDatabaseUsage =
    TursoDatabaseUsage(
        uuid = value.getString("uuid"),
        instances = value.array("instances").mapObjects(::databaseInstanceUsage),
        usage = databaseUsageDetail(value.getJSONObject("usage"))
    )

private fun databaseInstanceUsage(value: JSONObject): TursoDatabaseInstanceUsage =
    TursoDatabaseInstanceUsage(
        uuid = value.getString("uuid"),
        usage = databaseUsageDetail(value.getJSONObject("usage"))
    )

private fun databaseUsageDetail(value: JSONObject): TursoDatabaseUsageDetail =
    TursoDatabaseUsageDetail(
        rowsRead = value.getLong("rows_read"),
        rowsWritten = value.getLong("rows_written"),
        storageBytes = value.getLong("storage_bytes")
    )

private fun JSONObject.array(name: String): JSONArray =
    optJSONArray(name) ?: JSONArray()

private inline fun <T> JSONArray.mapObjects(transform: (JSONObject) -> T): List<T> {
    val values = ArrayList<T>(length())
    for (index in 0 until length()) {
        values += transform(getJSONObject(index))
    }
    return values
}

private fun JSONArray.stringList(): List<String> {
    val values = ArrayList<String>(length())
    for (index in 0 until length()) {
        values += getString(index)
    }
    return values
}

private fun JSONObject.optStringOrNull(name: String): String? =
    if (has(name) && !isNull(name)) getString(name) else null
