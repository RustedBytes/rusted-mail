package dev.mailjni

import org.json.JSONObject

internal object MailJsonImapMessageCodec {
    fun fetchQuery(query: FetchQuery): String = JSONObject()
        .put("mailbox", query.mailbox)
        .put("uidSet", query.uidSet)
        .put("limit", query.limit)
        .put("includePreview", query.includePreview)
        .toString()

    fun searchRequest(request: SearchRequest): String = JSONObject()
        .put("mailbox", request.mailbox)
        .put("query", request.query)
        .putOpt("from", request.from)
        .putOpt("to", request.to)
        .putOpt("subject", request.subject)
        .putOpt("body", request.body)
        .putOpt("text", request.text)
        .putOpt("seen", request.seen)
        .putOpt("flagged", request.flagged)
        .putOpt("deleted", request.deleted)
        .putOpt("answered", request.answered)
        .putOpt("since", request.since)
        .putOpt("before", request.before)
        .putOpt("on", request.on)
        .putOpt("sentSince", request.sentSince)
        .putOpt("sentBefore", request.sentBefore)
        .putOpt("sentOn", request.sentOn)
        .putOpt("larger", request.larger)
        .putOpt("smaller", request.smaller)
        .put("keywords", jsonStringArray(request.keywords))
        .put("unkeywords", jsonStringArray(request.unkeywords))
        .toString()

    fun sortRequest(request: SortRequest): String = JSONObject(searchRequest(request.search))
        .put("criteria", jsonStringArray(request.criteria.map { it.name }))
        .put("reverse", request.reverse)
        .put("charset", request.charset)
        .toString()

    fun threadRequest(request: ThreadRequest): String = JSONObject(searchRequest(request.search))
        .put("algorithm", request.algorithm.name)
        .put("charset", request.charset)
        .toString()

    fun bodyOptions(options: BodyOptions): String = JSONObject()
        .put("mailbox", options.mailbox)
        .put("markSeen", options.markSeen)
        .put("includeRaw", options.includeRaw)
        .putOpt("cryptoVerification", options.cryptoVerification?.let { MailJsonSendCryptoCodec.cryptoVerificationOptions(it) })
        .putOpt("cryptoDecryption", options.cryptoDecryption?.let { MailJsonSendCryptoCodec.cryptoDecryptionOptions(it) })
        .toString()

    fun attachmentChunkRequest(request: AttachmentChunkRequest): String = JSONObject()
        .put("mailbox", request.mailbox)
        .put("markSeen", request.markSeen)
        .put("offset", request.offset)
        .put("length", request.length)
        .putOpt("cryptoDecryption", request.cryptoDecryption?.let { MailJsonSendCryptoCodec.cryptoDecryptionOptions(it) })
        .toString()

    fun idleRequest(request: IdleRequest): String = JSONObject()
        .put("mailbox", request.mailbox)
        .put("timeoutMs", request.timeoutMs)
        .put("maxEvents", request.maxEvents)
        .toString()

    fun syncRequest(request: SyncRequest): String = JSONObject()
        .put("mailbox", request.mailbox)
        .putOpt("knownUidValidity", request.knownUidValidity)
        .putOpt("lastUid", request.lastUid)
        .putOpt("lastModSeq", request.lastModSeq)
        .put("knownUidSet", request.knownUidSet)
        .toString()

    fun uidSet(uidSet: String, mailbox: String = "INBOX"): String = JSONObject()
        .put("mailbox", mailbox)
        .put("uidSet", uidSet)
        .toString()

    fun mailboxes(envelopeJson: String): List<Mailbox> =
        envelopeValueArray(envelopeJson).mapJsonObjects { mailbox(it) }

    fun specialFolders(envelopeJson: String): SpecialFolders {
        val value = envelopeValue(envelopeJson)
        return SpecialFolders(
            inbox = value.optStringOrNull("inbox"),
            sent = value.optStringOrNull("sent"),
            drafts = value.optStringOrNull("drafts"),
            trash = value.optStringOrNull("trash"),
            archive = value.optStringOrNull("archive"),
            junk = value.optStringOrNull("junk")
        )
    }

    fun capabilities(envelopeJson: String): ImapCapabilities {
        val value = envelopeValue(envelopeJson)
        return ImapCapabilities(
            imap4rev1 = value.getBoolean("imap4rev1"),
            imap4rev2 = value.getBoolean("imap4rev2"),
            starttls = value.getBoolean("starttls"),
            loginDisabled = value.getBoolean("loginDisabled"),
            idle = value.getBoolean("idle"),
            namespace = value.getBoolean("namespace"),
            quota = value.getBoolean("quota"),
            sort = value.getBoolean("sort"),
            thread = value.getBoolean("thread"),
            unselect = value.getBoolean("unselect"),
            condstore = value.getBoolean("condstore"),
            qresync = value.getBoolean("qresync"),
            moveExt = value.getBoolean("moveExt"),
            uidplus = value.getBoolean("uidplus"),
            literalPlus = value.getBoolean("literalPlus"),
            literalMinus = value.getBoolean("literalMinus"),
            enable = value.getBoolean("enable"),
            compressDeflate = value.getBoolean("compressDeflate"),
            authPlain = value.getBoolean("authPlain"),
            authLogin = value.getBoolean("authLogin"),
            authXoauth2 = value.getBoolean("authXoauth2"),
            authOauthbearer = value.getBoolean("authOauthbearer")
        )
    }

    fun namespace(envelopeJson: String): ImapNamespace {
        val value = envelopeValue(envelopeJson)
        return ImapNamespace(
            personal = value.getJSONArray("personal").mapJsonObjects { namespaceEntry(it) },
            otherUsers = value.getJSONArray("otherUsers").mapJsonObjects { namespaceEntry(it) },
            shared = value.getJSONArray("shared").mapJsonObjects { namespaceEntry(it) },
            raw = value.getString("raw")
        )
    }

    fun mailboxStatus(envelopeJson: String): MailboxStatus {
        val value = envelopeValue(envelopeJson)
        return MailboxStatus(
            mailbox = value.getString("mailbox"),
            readOnly = value.getBoolean("readOnly")
        )
    }

    fun mailboxStats(envelopeJson: String): MailboxStats {
        val value = envelopeValue(envelopeJson)
        return MailboxStats(
            mailbox = value.getString("mailbox"),
            messages = value.optLongOrNull("messages"),
            recent = value.optLongOrNull("recent"),
            uidNext = value.optLongOrNull("uidNext"),
            uidValidity = value.optLongOrNull("uidValidity"),
            unseen = value.optLongOrNull("unseen"),
            highestModSeq = value.optLongOrNull("highestModSeq"),
            raw = value.getString("raw")
        )
    }

    fun syncResult(envelopeJson: String): SyncResult {
        val value = envelopeValue(envelopeJson)
        return SyncResult(
            mailbox = value.getString("mailbox"),
            uidValidity = value.optLongOrNull("uidValidity"),
            uidNext = value.optLongOrNull("uidNext"),
            highestModSeq = value.optLongOrNull("highestModSeq"),
            requiresFullResync = value.getBoolean("requiresFullResync"),
            newUids = value.getJSONArray("newUids").mapJsonLongs(),
            changedUids = value.getJSONArray("changedUids").mapJsonLongs(),
            vanishedUids = value.getJSONArray("vanishedUids").mapJsonLongs()
        )
    }

    fun mailboxQuota(envelopeJson: String): MailboxQuota {
        val value = envelopeValue(envelopeJson)
        return MailboxQuota(
            mailbox = value.getString("mailbox"),
            roots = value.getJSONArray("roots").mapJsonStrings(),
            resources = value.getJSONArray("resources").mapJsonObjects { quotaResource(it) },
            raw = value.getString("raw")
        )
    }

    fun summaries(envelopeJson: String): List<MessageSummary> =
        envelopeValueArray(envelopeJson).mapJsonObjects { summary(it) }

    fun uidList(envelopeJson: String): List<Long> =
        envelopeValueArray(envelopeJson).mapJsonLongs()

    fun threads(envelopeJson: String): List<MessageThread> =
        envelopeValueArray(envelopeJson).mapJsonObjects { thread(it) }

    fun body(envelopeJson: String): MessageBody = body(envelopeValue(envelopeJson))

    fun body(value: JSONObject): MessageBody = MessageBody(
            uid = value.getInt("uid"),
            subject = value.optStringOrNull("subject"),
            from = value.optStringOrNull("from"),
            to = value.optJSONArray("to").orEmptyJsonArray().mapJsonStrings(),
            cc = value.optJSONArray("cc").orEmptyJsonArray().mapJsonStrings(),
            replyTo = value.optJSONArray("replyTo").orEmptyJsonArray().mapJsonStrings(),
            messageId = value.optStringOrNull("messageId"),
            inReplyTo = value.optJSONArray("inReplyTo").orEmptyJsonArray().mapJsonStrings(),
            references = value.optJSONArray("references").orEmptyJsonArray().mapJsonStrings(),
            headers = value.optJSONArray("headers").orEmptyJsonArray().mapJsonObjects { messageHeader(it) },
            listUnsubscribe = value.optJSONArray("listUnsubscribe").orEmptyJsonArray().mapJsonStrings(),
            listUnsubscribePost = value.optStringOrNull("listUnsubscribePost"),
            date = value.optStringOrNull("date"),
            text = value.optStringOrNull("text"),
            html = value.optStringOrNull("html"),
            textParts = value.optJSONArray("textParts").orEmptyJsonArray().mapJsonStrings(),
            htmlParts = value.optJSONArray("htmlParts").orEmptyJsonArray().mapJsonStrings(),
            attachments = value.optJSONArray("attachments").orEmptyJsonArray().mapJsonObjects { attachmentInfo(it) },
            crypto = value.optJSONObject("crypto")?.let(::jsonMessageCryptoStatus) ?: MessageCryptoStatus(),
            raw = value.getString("raw")
        )

    fun attachmentData(envelopeJson: String): AttachmentData {
        val value = envelopeValue(envelopeJson)
        return AttachmentData(
            uid = value.getInt("uid"),
            index = value.getInt("index"),
            filename = value.optStringOrNull("filename"),
            contentType = value.optStringOrNull("contentType"),
            contentId = value.optStringOrNull("contentId"),
            size = value.getInt("size"),
            inline = value.getBoolean("inline"),
            base64 = value.getString("base64")
        )
    }

    fun attachmentChunk(envelopeJson: String): AttachmentChunk {
        val value = envelopeValue(envelopeJson)
        return AttachmentChunk(
            uid = value.getInt("uid"),
            index = value.getInt("index"),
            filename = value.optStringOrNull("filename"),
            contentType = value.optStringOrNull("contentType"),
            contentId = value.optStringOrNull("contentId"),
            size = value.getInt("size"),
            inline = value.getBoolean("inline"),
            offset = value.getInt("offset"),
            length = value.getInt("length"),
            eof = value.getBoolean("eof"),
            base64 = value.getString("base64")
        )
    }

    fun mailboxChanges(envelopeJson: String): MailboxChanges {
        val value = envelopeValue(envelopeJson)
        return MailboxChanges(
            mailbox = value.getString("mailbox"),
            timedOut = value.getBoolean("timedOut"),
            events = value.getJSONArray("events").mapJsonObjects { mailboxChangeEvent(it) }
        )
    }

    fun copyResult(envelopeJson: String): CopyResult {
        val value = envelopeValue(envelopeJson)
        return CopyResult(
            targetMailbox = value.getString("targetMailbox"),
            copied = value.getBoolean("copied"),
            response = value.getString("response")
        )
    }

    private fun mailbox(value: JSONObject): Mailbox = Mailbox(
        name = value.getString("name"),
        raw = value.getString("raw"),
        delimiter = value.optStringOrNull("delimiter"),
        attributes = value.optJSONArray("attributes").orEmptyJsonArray().mapJsonStrings(),
        specialUse = value.optStringOrNull("specialUse")?.let { enumJsonValue<SpecialUse>(it, "specialUse") }
    )

    private fun summary(value: JSONObject): MessageSummary = MessageSummary(
        seq = value.getInt("seq"),
        uid = if (value.isNull("uid")) null else value.getInt("uid"),
        flags = value.optJSONArray("flags").orEmptyJsonArray().mapJsonStrings(),
        seen = value.optBoolean("seen", false),
        answered = value.optBoolean("answered", false),
        flagged = value.optBoolean("flagged", false),
        deleted = value.optBoolean("deleted", false),
        draft = value.optBoolean("draft", false),
        size = if (value.isNull("size")) null else value.getInt("size"),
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
        attachmentCount = value.optInt("attachmentCount", 0),
        crypto = value.optJSONObject("crypto")?.let(::jsonMessageCryptoStatus) ?: MessageCryptoStatus()
    )

    private fun messageHeader(value: JSONObject): MessageHeader = MessageHeader(
        name = value.getString("name"),
        value = value.getString("value")
    )

    private fun attachmentInfo(value: JSONObject): AttachmentInfo = AttachmentInfo(
        index = value.getInt("index"),
        filename = value.optStringOrNull("filename"),
        contentType = value.optStringOrNull("contentType"),
        contentId = value.optStringOrNull("contentId"),
        size = value.getInt("size"),
        inline = value.getBoolean("inline")
    )

    private fun thread(value: JSONObject): MessageThread = MessageThread(
        uid = value.getLong("uid"),
        children = value.getJSONArray("children").mapJsonObjects { thread(it) }
    )

    private fun mailboxChangeEvent(value: JSONObject): MailboxChangeEvent = MailboxChangeEvent(
        kind = enumJsonValue(value.getString("kind"), "mailboxChangeKind"),
        raw = value.getString("raw")
    )

    private fun quotaResource(value: JSONObject): QuotaResource = QuotaResource(
        root = value.getString("root"),
        name = value.getString("name"),
        usage = value.getLong("usage"),
        limit = value.getLong("limit")
    )

    private fun namespaceEntry(value: JSONObject): NamespaceEntry = NamespaceEntry(
        prefix = value.getString("prefix"),
        delimiter = value.optStringOrNull("delimiter")
    )
}
