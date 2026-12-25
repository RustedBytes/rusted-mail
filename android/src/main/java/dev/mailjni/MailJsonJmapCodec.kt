package dev.mailjni

import org.json.JSONArray
import org.json.JSONObject

internal object MailJsonJmapCodec {
    fun jmapConfig(config: JmapConfig): String = JSONObject()
        .put("url", config.url)
        .put("credential", jsonCredential(config.credential))
        .putOpt("username", config.username)
        .put("timeoutMs", config.timeoutMs)
        .put("acceptInvalidCerts", config.acceptInvalidCerts)
        .put("trustedHosts", jsonStringArray(config.trustedHosts))
        .putOpt("defaultAccountId", config.defaultAccountId)
        .toString()

    fun jmapMailboxQueryRequest(request: JmapMailboxQueryRequest): String = JSONObject()
        .putOpt("role", request.role?.name)
        .putOpt("name", request.name)
        .putOpt("parentId", request.parentId)
        .putOpt("isSubscribed", request.isSubscribed)
        .put("sortByName", request.sortByName)
        .toString()

    fun jmapMailboxCreateRequest(request: JmapMailboxCreateRequest): String = JSONObject()
        .put("name", request.name)
        .putOpt("parentId", request.parentId)
        .putOpt("role", request.role?.name)
        .toString()

    fun jmapEmailQueryRequest(request: JmapEmailQueryRequest): String = JSONObject()
        .putOpt("inMailbox", request.inMailbox)
        .putOpt("text", request.text)
        .putOpt("from", request.from)
        .putOpt("to", request.to)
        .putOpt("subject", request.subject)
        .putOpt("body", request.body)
        .putOpt("hasKeyword", request.hasKeyword)
        .putOpt("notKeyword", request.notKeyword)
        .putOpt("hasAttachment", request.hasAttachment)
        .putOpt("after", request.after)
        .putOpt("before", request.before)
        .putOpt("minSize", request.minSize)
        .putOpt("maxSize", request.maxSize)
        .put("sort", JSONArray(request.sort.map { it.name }))
        .put("descending", request.descending)
        .putOpt("position", request.position)
        .putOpt("limit", request.limit)
        .put("calculateTotal", request.calculateTotal)
        .toString()

    fun jmapEmailImportRequest(request: JmapEmailImportRequest): String = JSONObject()
        .put("rawBase64", request.rawBase64)
        .put("mailboxIds", jsonStringArray(request.mailboxIds))
        .put("keywords", jsonStringArray(request.keywords))
        .putOpt("receivedAt", request.receivedAt)
        .toString()

    fun jmapEmailSetMailboxesRequest(request: JmapEmailSetMailboxesRequest): String = JSONObject()
        .put("mailboxIds", jsonStringArray(request.mailboxIds))
        .toString()

    fun jmapEmailSetKeywordsRequest(request: JmapEmailSetKeywordsRequest): String = JSONObject()
        .put("keywords", jsonStringArray(request.keywords))
        .toString()

    fun jmapOpenSession(envelopeJson: String): JmapOpenSessionResult {
        val value = envelopeValue(envelopeJson)
        return JmapOpenSessionResult(
            sessionId = value.getLong("sessionId"),
            defaultAccountId = value.getString("defaultAccountId")
        )
    }

    fun jmapSessionInfo(envelopeJson: String): JmapSessionInfo {
        val value = envelopeValue(envelopeJson)
        return JmapSessionInfo(
            sessionId = value.getLong("sessionId"),
            username = value.getString("username"),
            sessionUrl = value.getString("sessionUrl"),
            defaultAccountId = value.getString("defaultAccountId"),
            state = value.getString("state"),
            apiUrl = value.getString("apiUrl"),
            downloadUrl = value.getString("downloadUrl"),
            uploadUrl = value.getString("uploadUrl"),
            eventSourceUrl = value.getString("eventSourceUrl"),
            capabilities = value.getJSONArray("capabilities").mapJsonStrings(),
            accounts = value.getJSONArray("accounts").mapJsonObjects { jmapAccountInfo(it) }
        )
    }

    fun jmapMailboxes(envelopeJson: String): List<JmapMailbox> =
        envelopeValueArray(envelopeJson).mapJsonObjects { jmapMailbox(it) }

    fun jmapMailbox(envelopeJson: String): JmapMailbox =
        jmapMailbox(envelopeValue(envelopeJson))

    fun jmapMailboxOrNull(envelopeJson: String): JmapMailbox? {
        val value = envelopeValue(envelopeJson)
        return if (value.length() == 0) null else jmapMailbox(value)
    }

    fun jmapQueryResult(envelopeJson: String): JmapQueryResult {
        val value = envelopeValue(envelopeJson)
        return JmapQueryResult(
            accountId = value.getString("accountId"),
            queryState = value.getString("queryState"),
            canCalculateChanges = value.getBoolean("canCalculateChanges"),
            position = value.getInt("position"),
            total = value.optIntOrNull("total"),
            limit = value.optIntOrNull("limit"),
            ids = value.getJSONArray("ids").mapJsonStrings()
        )
    }

    fun jmapEmail(envelopeJson: String): JmapEmail =
        jmapEmail(envelopeValue(envelopeJson))

    fun jmapEmailOrNull(envelopeJson: String): JmapEmail? {
        val value = envelopeValue(envelopeJson)
        return if (value.length() == 0) null else jmapEmail(value)
    }

    private fun jmapAccountInfo(value: JSONObject): JmapAccountInfo = JmapAccountInfo(
        id = value.getString("id"),
        name = value.getString("name"),
        isPersonal = value.getBoolean("isPersonal"),
        isReadOnly = value.getBoolean("isReadOnly"),
        capabilities = value.getJSONArray("capabilities").mapJsonStrings()
    )

    private fun jmapMailbox(value: JSONObject): JmapMailbox = JmapMailbox(
        id = value.getString("id"),
        name = value.optStringOrNull("name"),
        parentId = value.optStringOrNull("parentId"),
        role = value.optStringOrNull("role"),
        sortOrder = value.getInt("sortOrder"),
        totalEmails = value.getInt("totalEmails"),
        unreadEmails = value.getInt("unreadEmails"),
        totalThreads = value.getInt("totalThreads"),
        unreadThreads = value.getInt("unreadThreads"),
        isSubscribed = value.getBoolean("isSubscribed"),
        rights = value.optJSONObject("rights")?.let { rights ->
            JmapMailboxRights(
                mayReadItems = rights.getBoolean("mayReadItems"),
                mayAddItems = rights.getBoolean("mayAddItems"),
                mayRemoveItems = rights.getBoolean("mayRemoveItems"),
                maySetSeen = rights.getBoolean("maySetSeen"),
                maySetKeywords = rights.getBoolean("maySetKeywords"),
                mayCreateChild = rights.getBoolean("mayCreateChild"),
                mayRename = rights.getBoolean("mayRename"),
                mayDelete = rights.getBoolean("mayDelete"),
                maySubmit = rights.getBoolean("maySubmit")
            )
        }
    )

    private fun jmapEmail(value: JSONObject): JmapEmail = JmapEmail(
        id = value.getString("id"),
        blobId = value.optStringOrNull("blobId"),
        threadId = value.optStringOrNull("threadId"),
        mailboxIds = value.getJSONArray("mailboxIds").mapJsonStrings(),
        keywords = value.getJSONArray("keywords").mapJsonStrings(),
        size = value.getInt("size"),
        receivedAt = value.optLongOrNull("receivedAt"),
        sentAt = value.optLongOrNull("sentAt"),
        messageId = value.getJSONArray("messageId").mapJsonStrings(),
        inReplyTo = value.getJSONArray("inReplyTo").mapJsonStrings(),
        references = value.getJSONArray("references").mapJsonStrings(),
        from = value.getJSONArray("from").mapJsonObjects { jmapEmailAddress(it) },
        to = value.getJSONArray("to").mapJsonObjects { jmapEmailAddress(it) },
        cc = value.getJSONArray("cc").mapJsonObjects { jmapEmailAddress(it) },
        bcc = value.getJSONArray("bcc").mapJsonObjects { jmapEmailAddress(it) },
        replyTo = value.getJSONArray("replyTo").mapJsonObjects { jmapEmailAddress(it) },
        subject = value.optStringOrNull("subject"),
        preview = value.optStringOrNull("preview"),
        hasAttachment = value.getBoolean("hasAttachment"),
        textBody = value.getJSONArray("textBody").mapJsonObjects { jmapEmailBodyPart(it) },
        htmlBody = value.getJSONArray("htmlBody").mapJsonObjects { jmapEmailBodyPart(it) },
        attachments = value.getJSONArray("attachments").mapJsonObjects { jmapEmailBodyPart(it) }
    )

    private fun jmapEmailAddress(value: JSONObject): JmapEmailAddress = JmapEmailAddress(
        name = value.optStringOrNull("name"),
        email = value.getString("email")
    )

    private fun jmapEmailBodyPart(value: JSONObject): JmapEmailBodyPart = JmapEmailBodyPart(
        partId = value.optStringOrNull("partId"),
        blobId = value.optStringOrNull("blobId"),
        size = value.getInt("size"),
        name = value.optStringOrNull("name"),
        contentType = value.optStringOrNull("contentType"),
        charset = value.optStringOrNull("charset"),
        disposition = value.optStringOrNull("disposition"),
        contentId = value.optStringOrNull("contentId")
    )
}
