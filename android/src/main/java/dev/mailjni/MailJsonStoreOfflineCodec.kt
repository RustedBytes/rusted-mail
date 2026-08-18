package dev.mailjni

import org.json.JSONArray
import org.json.JSONObject

internal object MailJsonStoreOfflineCodec {
    fun localMessageUpsert(accountId: String, messages: List<LocalMessageRecord>): String = JSONObject()
        .put("accountId", accountId)
        .put("messages", JSONArray(messages.map(::localMessageRecordJson)))
        .toString()

    fun localSearchRequest(request: LocalSearchRequest): String = JSONObject()
        .put("accountId", request.accountId)
        .putOpt("mailbox", request.mailbox)
        .put("query", request.query)
        .put("includeDeleted", request.includeDeleted)
        .putOpt("limit", request.limit)
        .put("offset", request.offset)
        .toString()

    fun localMailboxState(state: LocalMailboxState): String = JSONObject()
        .put("accountId", state.accountId)
        .put("mailbox", state.mailbox)
        .putOpt("uidValidity", state.uidValidity)
        .putOpt("uidNext", state.uidNext)
        .putOpt("highestModSeq", state.highestModSeq)
        .put("knownUidSet", state.knownUidSet)
        .put("updatedAtMs", state.updatedAtMs)
        .toString()

    fun offlineOperationRequest(request: OfflineOperationRequest): String = JSONObject()
        .put("accountId", request.accountId)
        .put("kind", request.kind.name)
        .put("mailbox", request.mailbox)
        .putOpt("uidSet", request.uidSet)
        .putOpt("targetMailbox", request.targetMailbox)
        .putOpt("flag", request.flag)
        .putOpt("enabled", request.enabled)
        .put("expunge", request.expunge)
        .putOpt("payloadJson", request.payloadJson)
        .putOpt("baseUidValidity", request.baseUidValidity)
        .putOpt("baseModSeq", request.baseModSeq)
        .toString()

    fun localMessages(envelopeJson: String): List<LocalMessageRecord> =
        envelopeValueArray(envelopeJson).mapJsonObjects { localMessageRecord(it) }

    fun localMessage(envelopeJson: String): LocalMessageRecord =
        localMessageRecord(envelopeValue(envelopeJson))

    fun localMailboxState(envelopeJson: String): LocalMailboxState {
        val value = envelopeValue(envelopeJson)
        return LocalMailboxState(
            accountId = value.getString("accountId"),
            mailbox = value.getString("mailbox"),
            uidValidity = value.optLongOrNull("uidValidity"),
            uidNext = value.optLongOrNull("uidNext"),
            highestModSeq = value.optLongOrNull("highestModSeq"),
            knownUidSet = value.optString("knownUidSet", ""),
            updatedAtMs = value.optLong("updatedAtMs", 0)
        )
    }

    fun offlineOperation(envelopeJson: String): OfflineOperation =
        offlineOperation(envelopeValue(envelopeJson))

    fun offlineOperations(envelopeJson: String): List<OfflineOperation> =
        envelopeValueArray(envelopeJson).mapJsonObjects { offlineOperation(it) }

    fun offlineReplayResult(envelopeJson: String): OfflineReplayResult {
        val value = envelopeValue(envelopeJson)
        return OfflineReplayResult(
            accountId = value.getString("accountId"),
            attempted = value.getInt("attempted"),
            applied = value.getInt("applied"),
            conflicted = value.getInt("conflicted"),
            failed = value.getInt("failed"),
            remainingPending = value.getInt("remainingPending")
        )
    }

    fun storeSyncStats(envelopeJson: String): StoreSyncStats {
        val value = envelopeValue(envelopeJson)
        return StoreSyncStats(
            available = value.getBoolean("available"),
            pushed = if (value.isNull("pushed")) null else value.getBoolean("pushed"),
            pulled = if (value.isNull("pulled")) null else value.getBoolean("pulled"),
            checkpointed = if (value.isNull("checkpointed")) null else value.getBoolean("checkpointed"),
            message = value.optStringOrNull("message")
        )
    }

    private fun localMessageRecordJson(message: LocalMessageRecord): JSONObject = JSONObject()
        .put("accountId", message.accountId)
        .put("mailbox", message.mailbox)
        .put("uid", message.uid)
        .putOpt("uidValidity", message.uidValidity)
        .putOpt("modSeq", message.modSeq)
        .put("flags", jsonStringArray(message.flags))
        .put("seen", message.seen)
        .put("answered", message.answered)
        .put("flagged", message.flagged)
        .put("deleted", message.deleted)
        .put("draft", message.draft)
        .putOpt("size", message.size)
        .putOpt("internalDate", message.internalDate)
        .putOpt("subject", message.subject)
        .putOpt("from", message.from)
        .put("to", jsonStringArray(message.to))
        .put("cc", jsonStringArray(message.cc))
        .put("replyTo", jsonStringArray(message.replyTo))
        .putOpt("messageId", message.messageId)
        .put("headers", jsonMessageHeaders(message.headers))
        .put("listUnsubscribe", jsonStringArray(message.listUnsubscribe))
        .putOpt("listUnsubscribePost", message.listUnsubscribePost)
        .putOpt("date", message.date)
        .putOpt("preview", message.preview)
        .putOpt("text", message.text)
        .putOpt("html", message.html)
        .put("attachmentCount", message.attachmentCount)
        .put("updatedAtMs", message.updatedAtMs)

    private fun localMessageRecord(value: JSONObject): LocalMessageRecord = LocalMessageRecord(
        accountId = value.getString("accountId"),
        mailbox = value.getString("mailbox"),
        uid = value.getInt("uid"),
        uidValidity = value.optLongOrNull("uidValidity"),
        modSeq = value.optLongOrNull("modSeq"),
        flags = value.optJSONArray("flags").orEmptyJsonArray().mapJsonStrings(),
        seen = value.optBoolean("seen", false),
        answered = value.optBoolean("answered", false),
        flagged = value.optBoolean("flagged", false),
        deleted = value.optBoolean("deleted", false),
        draft = value.optBoolean("draft", false),
        size = value.optIntOrNull("size"),
        internalDate = value.optStringOrNull("internalDate"),
        subject = value.optStringOrNull("subject"),
        from = value.optStringOrNull("from"),
        to = value.optJSONArray("to").orEmptyJsonArray().mapJsonStrings(),
        cc = value.optJSONArray("cc").orEmptyJsonArray().mapJsonStrings(),
        replyTo = value.optJSONArray("replyTo").orEmptyJsonArray().mapJsonStrings(),
        messageId = value.optStringOrNull("messageId"),
        headers = value.optJSONArray("headers").orEmptyJsonArray().mapJsonObjects { messageHeader(it) },
        listUnsubscribe = value.optJSONArray("listUnsubscribe").orEmptyJsonArray().mapJsonStrings(),
        listUnsubscribePost = value.optStringOrNull("listUnsubscribePost"),
        date = value.optStringOrNull("date"),
        preview = value.optStringOrNull("preview"),
        text = value.optStringOrNull("text"),
        html = value.optStringOrNull("html"),
        attachmentCount = value.optInt("attachmentCount", 0),
        updatedAtMs = value.optLong("updatedAtMs", 0)
    )

    private fun offlineOperation(value: JSONObject): OfflineOperation = OfflineOperation(
        id = value.getLong("id"),
        accountId = value.getString("accountId"),
        kind = enumJsonValue(value.getString("kind"), "offlineOperationKind"),
        mailbox = value.getString("mailbox"),
        uidSet = value.optStringOrNull("uidSet"),
        targetMailbox = value.optStringOrNull("targetMailbox"),
        flag = value.optStringOrNull("flag"),
        enabled = if (value.isNull("enabled")) null else value.getBoolean("enabled"),
        expunge = value.getBoolean("expunge"),
        payloadJson = value.optStringOrNull("payloadJson"),
        baseUidValidity = value.optLongOrNull("baseUidValidity"),
        baseModSeq = value.optLongOrNull("baseModSeq"),
        status = enumJsonValue(value.getString("status"), "offlineOperationStatus"),
        attempts = value.getInt("attempts"),
        lastError = value.optStringOrNull("lastError"),
        createdAtMs = value.getLong("createdAtMs"),
        updatedAtMs = value.getLong("updatedAtMs")
    )

    private fun messageHeader(value: JSONObject): MessageHeader = MessageHeader(
        name = value.getString("name"),
        value = value.getString("value")
    )
}
