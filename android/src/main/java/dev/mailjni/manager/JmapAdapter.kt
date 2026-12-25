package dev.mailjni.manager

import dev.mailjni.AccountConfig
import dev.mailjni.BodyOptions
import dev.mailjni.Credential
import dev.mailjni.CryptoDecryptionOptions
import dev.mailjni.CryptoVerificationOptions
import dev.mailjni.FetchQuery
import dev.mailjni.JmapClient
import dev.mailjni.JmapConfig
import dev.mailjni.JmapEmail
import dev.mailjni.JmapEmailAddress
import dev.mailjni.JmapEmailQueryRequest
import dev.mailjni.JmapEmailSort
import dev.mailjni.JmapMailbox
import dev.mailjni.JmapMailboxQueryRequest
import dev.mailjni.MailClient
import dev.mailjni.MailError
import dev.mailjni.MailErrorCode
import dev.mailjni.Mailbox
import dev.mailjni.MessageBody
import dev.mailjni.MessageSummary
import dev.mailjni.OfflineReplayResult
import dev.mailjni.RuntimeConfig
import dev.mailjni.SearchRequest
import dev.mailjni.SpecialUse
import dev.mailjni.SyncRequest

internal class JmapAdapter(
    private val profile: MailAccountProfile,
    private val config: MailProtocolConfig.Jmap,
    private val credentialProvider: MailCredentialProvider,
    private val runtimeConfig: RuntimeConfig
) : MailProtocolAdapter {
    private var client: JmapClient? = null

    override val accountId: String = profile.id
    override val protocol: MailProtocol = MailProtocol.JMAP
    override val jmapClient: JmapClient?
        get() = client

    override suspend fun connect() {
        if (client != null) {
            return
        }

        val credential = credentialProvider.credentialFor(profile.id)
        client = openWithCredential(credential)
    }

    override suspend fun refreshMailboxes(): List<UnifiedMailbox> =
        requireClient().listMailboxes(JmapMailboxQueryRequest()).map { it.toUnifiedMailbox() }

    override suspend fun syncMailbox(
        mailboxId: String,
        mode: SyncMode,
        previousState: UnifiedSyncState?
    ): MailboxSyncPayload {
        val result = requireClient().queryEmails(
            JmapEmailQueryRequest(
                inMailbox = mailboxId,
                sort = listOf(JmapEmailSort.RECEIVED_AT),
                descending = true,
                limit = DEFAULT_SYNC_LIMIT
            )
        )
        val messages = result.ids
            .take(DEFAULT_SYNC_LIMIT)
            .map { requireClient().getEmail(it).toUnifiedMessageSummary(profile.id, mailboxId) }

        return MailboxSyncPayload(
            messages = messages,
            state = UnifiedSyncState(
                accountId = profile.id,
                mailboxId = mailboxId,
                protocol = MailProtocol.JMAP,
                jmapState = result.queryState,
                totalMessages = result.total
            )
        )
    }

    override suspend fun search(request: UnifiedSearchRequest): List<UnifiedMessageSummary> {
        val result = requireClient().queryEmails(
            request.toJmapEmailQueryRequest().copy(
                descending = true,
                limit = request.limit.coerceAtLeast(0)
            )
        )
        val fallbackMailboxId = request.mailboxId.orEmpty()
        return result.ids
            .take(request.limit.coerceAtLeast(0))
            .map { requireClient().getEmail(it).toUnifiedMessageSummary(profile.id, fallbackMailboxId) }
    }

    override suspend fun getMessage(
        messageId: UnifiedMessageId,
        cryptoVerification: CryptoVerificationOptions?,
        cryptoDecryption: CryptoDecryptionOptions?
    ): UnifiedMessageBody {
        messageId.requireProtocol(MailProtocol.JMAP, profile.id)
        return requireClient().getEmail(messageId.raw).toUnifiedMessageBody(profile.id, messageId.mailboxId)
    }

    override fun streamAttachmentChunks(
        messageId: UnifiedMessageId,
        attachment: UnifiedAttachment
    ): kotlinx.coroutines.flow.Flow<UnifiedAttachmentChunk> {
        throw MailManagerException(
            MailErrorCode.INVALID_REQUEST,
            "JMAP attachment streaming is not exposed by the native client yet"
        )
    }

    override suspend fun markRead(messageIds: List<UnifiedMessageId>, read: Boolean) {
        messageIds.requireProtocol(MailProtocol.JMAP, profile.id)
        messageIds.forEach { requireClient().setEmailKeyword(it.raw, UnifiedFlag.SEEN.jmapKeyword, read) }
    }

    override suspend fun flag(messageIds: List<UnifiedMessageId>, flag: UnifiedFlag, enabled: Boolean) {
        messageIds.requireProtocol(MailProtocol.JMAP, profile.id)
        messageIds.forEach { requireClient().setEmailKeyword(it.raw, flag.jmapKeyword, enabled) }
    }

    override suspend fun move(messageIds: List<UnifiedMessageId>, targetMailboxId: String) {
        messageIds.requireProtocol(MailProtocol.JMAP, profile.id)
        messageIds.forEach { requireClient().setEmailMailboxes(it.raw, listOf(targetMailboxId)) }
    }

    override suspend fun delete(messageIds: List<UnifiedMessageId>, expunge: Boolean) {
        messageIds.requireProtocol(MailProtocol.JMAP, profile.id)
        messageIds.forEach { requireClient().destroyEmail(it.raw) }
    }

    override suspend fun send(request: UnifiedSendRequest): UnifiedSendResult {
        throw MailManagerException(
            MailErrorCode.INVALID_REQUEST,
            "JMAP send is not exposed by the native client yet"
        )
    }

    override suspend fun saveDraft(request: UnifiedSendRequest): UnifiedDraftResult {
        throw MailManagerException(
            MailErrorCode.INVALID_REQUEST,
            "JMAP draft saving is not exposed by the native client yet"
        )
    }

    override suspend fun replayOfflineQueue(maxOperations: Int): OfflineReplayResult =
        OfflineReplayResult(
            accountId = profile.id,
            attempted = 0,
            applied = 0,
            conflicted = 0,
            failed = 0,
            remainingPending = 0
        )

    override suspend fun close() {
        client?.close()
        client = null
    }

    private suspend fun openWithCredential(credential: Credential): JmapClient {
        val jmapConfig = JmapConfig(
            url = config.url,
            credential = credential,
            username = config.username,
            timeoutMs = runtimeConfig.timeoutMs,
            trustedHosts = config.trustedHosts,
            defaultAccountId = config.defaultAccountId
        )

        return try {
            JmapClient.open(jmapConfig)
        } catch (error: MailError) {
            val refreshedToken = credentialProvider.refreshOAuthToken(profile.id)
            if (refreshedToken != null && error.code == MailErrorCode.AUTH) {
                JmapClient.open(jmapConfig.copy(credential = Credential.OAuth(refreshedToken)))
            } else {
                throw error
            }
        }
    }

    private fun requireClient(): JmapClient =
        client ?: throw MailManagerException.invalidRequest("Account ${profile.id} is not connected")

    private companion object {
        const val DEFAULT_SYNC_LIMIT = 250
    }
}
