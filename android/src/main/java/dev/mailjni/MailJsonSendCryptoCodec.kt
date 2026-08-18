package dev.mailjni

import org.json.JSONArray
import org.json.JSONObject

internal object MailJsonSendCryptoCodec {
    fun cryptoTrustRecordUpsert(record: CryptoTrustRecord): String = JSONObject()
        .put("record", cryptoTrustRecord(record))
        .toString()

    fun cryptoTrustRecordListRequest(request: CryptoTrustRecordListRequest): String = JSONObject()
        .put("accountId", request.accountId)
        .putOpt("scope", request.scope?.name)
        .putOpt("scopeValue", request.scopeValue)
        .putOpt("protocol", request.protocol?.name)
        .put("includeExpired", request.includeExpired)
        .toString()

    fun cryptoTrustPolicyUpsert(policy: CryptoTrustPolicy): String = JSONObject()
        .put("policy", cryptoTrustPolicy(policy))
        .toString()

    fun cryptoTrustAnchorImportRequest(request: CryptoTrustAnchorImportRequest): String = JSONObject()
        .put("accountId", request.accountId)
        .putOpt("scope", request.scope?.name)
        .putOpt("scopeValue", request.scopeValue)
        .put("source", request.source.name)
        .put("materials", JSONArray(request.materials.map(::jsonCryptoKeyMaterial)))
        .toString()

    fun sendRequest(request: SendRequest): String = JSONObject()
        .putOpt("from", request.from)
        .put("to", jsonStringArray(request.to))
        .put("cc", jsonStringArray(request.cc))
        .put("bcc", jsonStringArray(request.bcc))
        .put("replyTo", jsonStringArray(request.replyTo))
        .put("subject", request.subject)
        .putOpt("text", request.text)
        .putOpt("html", request.html)
        .putOpt("messageId", request.messageId)
        .putOpt("inReplyTo", request.inReplyTo)
        .put("references", jsonStringArray(request.references))
        .putOpt("priority", request.priority?.name)
        .put("headers", jsonHeaders(request.headers))
        .put("attachments", sendAttachments(request.attachments))
        .putOpt("crypto", request.crypto?.let(::outboundCrypto))
        .toString()

    fun replyRequest(request: ReplyRequest): String = JSONObject()
        .put("originalMessageId", request.originalMessageId)
        .put("originalReferences", jsonStringArray(request.originalReferences))
        .putOpt("from", request.from)
        .put("to", jsonStringArray(request.to))
        .put("cc", jsonStringArray(request.cc))
        .put("bcc", jsonStringArray(request.bcc))
        .put("replyTo", jsonStringArray(request.replyTo))
        .put("subject", request.subject)
        .putOpt("text", request.text)
        .putOpt("html", request.html)
        .putOpt("messageId", request.messageId)
        .putOpt("priority", request.priority?.name)
        .put("headers", jsonHeaders(request.headers))
        .put("attachments", sendAttachments(request.attachments))
        .putOpt("crypto", request.crypto?.let(::outboundCrypto))
        .toString()

    fun forwardRequest(request: ForwardRequest): String = JSONObject()
        .put("originalSubject", request.originalSubject)
        .putOpt("from", request.from)
        .put("to", jsonStringArray(request.to))
        .put("cc", jsonStringArray(request.cc))
        .put("bcc", jsonStringArray(request.bcc))
        .put("replyTo", jsonStringArray(request.replyTo))
        .putOpt("text", request.text)
        .putOpt("html", request.html)
        .putOpt("messageId", request.messageId)
        .putOpt("priority", request.priority?.name)
        .put("headers", jsonHeaders(request.headers))
        .put("attachments", sendAttachments(request.attachments))
        .putOpt("crypto", request.crypto?.let(::outboundCrypto))
        .toString()

    fun cryptoTrustRecords(envelopeJson: String): List<CryptoTrustRecord> =
        envelopeValueArray(envelopeJson).mapJsonObjects { cryptoTrustRecord(it) }

    fun cryptoTrustPolicy(envelopeJson: String): CryptoTrustPolicy =
        cryptoTrustPolicy(envelopeValue(envelopeJson))

    fun sendResult(envelopeJson: String): SendResult {
        val value = envelopeValue(envelopeJson)
        return SendResult(
            accepted = value.getBoolean("accepted"),
            response = value.getString("response")
        )
    }

    fun sendAndSaveResult(envelopeJson: String): SendAndSaveResult {
        val value = envelopeValue(envelopeJson)
        return SendAndSaveResult(
            accepted = value.getBoolean("accepted"),
            smtpResponse = value.getString("smtpResponse"),
            sentMailbox = value.getString("sentMailbox"),
            appended = value.getBoolean("appended"),
            appendResponse = value.getString("appendResponse")
        )
    }

    fun saveDraftResult(envelopeJson: String): SaveDraftResult {
        val value = envelopeValue(envelopeJson)
        return SaveDraftResult(
            mailbox = value.getString("mailbox"),
            appended = value.getBoolean("appended"),
            response = value.getString("response")
        )
    }

    fun cryptoVerificationOptions(options: CryptoVerificationOptions): JSONObject = JSONObject()
        .put("materials", JSONArray(options.materials.map(::jsonCryptoKeyMaterial)))
        .put("trustedSignerIds", jsonStringArray(options.trustedSignerIds))
        .put("rejectedSignerIds", jsonStringArray(options.rejectedSignerIds))
        .put("requireSigned", options.requireSigned)
        .put("requireValidSignature", options.requireValidSignature)
        .put("requireTrustedSigner", options.requireTrustedSigner)

    fun cryptoDecryptionOptions(options: CryptoDecryptionOptions): JSONObject = JSONObject()
        .put("materials", JSONArray(options.materials.map(::jsonCryptoKeyMaterial)))

    private fun outboundCrypto(crypto: OutboundCrypto): JSONObject = JSONObject()
        .put("protocol", crypto.protocol.name)
        .put("mode", crypto.mode.name)
        .putOpt("signer", crypto.signer?.let(::cryptoSigner))
        .put("recipients", JSONArray(crypto.recipients.map(::cryptoRecipient)))
        .put("detachedSignature", crypto.detachedSignature)

    private fun cryptoRecipient(recipient: CryptoRecipient): JSONObject = JSONObject()
        .put("material", jsonCryptoKeyMaterial(recipient.material))

    private fun cryptoSigner(signer: CryptoSigner): JSONObject = JSONObject()
        .putOpt("publicMaterial", signer.publicMaterial?.let(::jsonCryptoKeyMaterial))
        .put("privateMaterial", jsonCryptoKeyMaterial(signer.privateMaterial))

    private fun cryptoTrustRecord(record: CryptoTrustRecord): JSONObject = JSONObject()
        .put("id", record.id)
        .put("accountId", record.accountId)
        .put("scope", record.scope.name)
        .put("scopeValue", record.scopeValue)
        .putOpt("protocol", record.protocol?.name)
        .put("kind", record.kind.name)
        .putOpt("material", record.material?.let(::jsonCryptoKeyMaterial))
        .put("signerIds", jsonStringArray(record.signerIds))
        .put("issuerSerialIds", jsonStringArray(record.issuerSerialIds))
        .put("decision", record.decision.name)
        .put("source", record.source.name)
        .putOpt("sourceUri", record.sourceUri)
        .putOpt("sourceHeader", record.sourceHeader)
        .putOpt("confidence", record.confidence)
        .put("revocationStatus", record.revocationStatus.name)
        .putOpt("revocationCheckedAtMs", record.revocationCheckedAtMs)
        .putOpt("revocationNextCheckAtMs", record.revocationNextCheckAtMs)
        .putOpt("revocationError", record.revocationError)
        .putOpt("validFromMs", record.validFromMs)
        .putOpt("validUntilMs", record.validUntilMs)
        .putOpt("supersedesRecordId", record.supersedesRecordId)
        .putOpt("supersededByRecordId", record.supersededByRecordId)
        .put("createdAtMs", record.createdAtMs)
        .put("updatedAtMs", record.updatedAtMs)

    private fun cryptoTrustPolicy(policy: CryptoTrustPolicy): JSONObject = JSONObject()
        .put("accountId", policy.accountId)
        .put("tofu", policy.tofu.name)
        .put("autocrypt", policy.autocrypt.name)
        .put("wkd", policy.wkd.name)
        .put("osCaImport", policy.osCaImport.name)
        .put("revocation", policy.revocation.name)
        .put("networkTimeoutMs", policy.networkTimeoutMs)
        .put("cacheTtlMs", policy.cacheTtlMs)
        .put("createdAtMs", policy.createdAtMs)
        .put("updatedAtMs", policy.updatedAtMs)

    private fun cryptoTrustRecord(value: JSONObject): CryptoTrustRecord = CryptoTrustRecord(
        id = value.getString("id"),
        accountId = value.getString("accountId"),
        scope = enumJsonValue(value.getString("scope"), "cryptoTrustScope"),
        scopeValue = value.getString("scopeValue"),
        protocol = value.optStringOrNull("protocol")?.let { enumJsonValue<CryptoProtocol>(it, "protocol") },
        kind = enumJsonValue(value.getString("kind"), "cryptoTrustRecordKind"),
        material = value.optJSONObject("material")?.let(::jsonCryptoKeyMaterial),
        signerIds = value.optJSONArray("signerIds").orEmptyJsonArray().mapJsonStrings(),
        issuerSerialIds = value.optJSONArray("issuerSerialIds").orEmptyJsonArray().mapJsonStrings(),
        decision = enumJsonValue(value.getString("decision"), "cryptoTrustDecision"),
        source = value.optStringOrNull("source")
            ?.let { enumJsonValue<CryptoTrustSource>(it, "cryptoTrustSource") }
            ?: CryptoTrustSource.MANUAL,
        sourceUri = value.optStringOrNull("sourceUri"),
        sourceHeader = value.optStringOrNull("sourceHeader"),
        confidence = value.optIntOrNull("confidence"),
        revocationStatus = value.optStringOrNull("revocationStatus")
            ?.let { enumJsonValue<CryptoRevocationStatus>(it, "cryptoRevocationStatus") }
            ?: CryptoRevocationStatus.NOT_CHECKED,
        revocationCheckedAtMs = value.optLongOrNull("revocationCheckedAtMs"),
        revocationNextCheckAtMs = value.optLongOrNull("revocationNextCheckAtMs"),
        revocationError = value.optStringOrNull("revocationError"),
        validFromMs = value.optLongOrNull("validFromMs"),
        validUntilMs = value.optLongOrNull("validUntilMs"),
        supersedesRecordId = value.optStringOrNull("supersedesRecordId"),
        supersededByRecordId = value.optStringOrNull("supersededByRecordId"),
        createdAtMs = value.optLong("createdAtMs", 0),
        updatedAtMs = value.optLong("updatedAtMs", 0)
    )

    private fun cryptoTrustPolicy(value: JSONObject): CryptoTrustPolicy = CryptoTrustPolicy(
        accountId = value.getString("accountId"),
        tofu = value.optStringOrNull("tofu")
            ?.let { enumJsonValue<CryptoTrustDiscoveryMode>(it, "cryptoTrustDiscoveryMode") }
            ?: CryptoTrustDiscoveryMode.PENDING_ONLY,
        autocrypt = value.optStringOrNull("autocrypt")
            ?.let { enumJsonValue<CryptoTrustDiscoveryMode>(it, "cryptoTrustDiscoveryMode") }
            ?: CryptoTrustDiscoveryMode.PENDING_ONLY,
        wkd = value.optStringOrNull("wkd")
            ?.let { enumJsonValue<CryptoTrustDiscoveryMode>(it, "cryptoTrustDiscoveryMode") }
            ?: CryptoTrustDiscoveryMode.DISABLED,
        osCaImport = value.optStringOrNull("osCaImport")
            ?.let { enumJsonValue<CryptoTrustDiscoveryMode>(it, "cryptoTrustDiscoveryMode") }
            ?: CryptoTrustDiscoveryMode.DISABLED,
        revocation = value.optStringOrNull("revocation")
            ?.let { enumJsonValue<CryptoRevocationMode>(it, "cryptoRevocationMode") }
            ?: CryptoRevocationMode.SOFT_FAIL,
        networkTimeoutMs = value.optLong("networkTimeoutMs", 3000),
        cacheTtlMs = value.optLong("cacheTtlMs", 86400000),
        createdAtMs = value.optLong("createdAtMs", 0),
        updatedAtMs = value.optLong("updatedAtMs", 0)
    )

    private fun sendAttachments(values: List<SendAttachment>): JSONArray = JSONArray(values.map {
        JSONObject()
            .put("filename", it.filename)
            .put("contentType", it.contentType)
            .putOpt("contentId", it.contentId)
            .put("inline", it.inline)
            .putOpt("base64", it.base64)
            .putOpt("path", it.path)
    })
}
