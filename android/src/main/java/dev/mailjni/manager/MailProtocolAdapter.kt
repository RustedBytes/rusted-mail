package dev.mailjni.manager

import dev.mailjni.CryptoDecryptionOptions
import dev.mailjni.CryptoVerificationOptions
import dev.mailjni.JmapClient
import dev.mailjni.MailClient
import dev.mailjni.OfflineReplayResult
import kotlinx.coroutines.flow.Flow

internal data class MailboxSyncPayload(
    val messages: List<UnifiedMessageSummary>,
    val state: UnifiedSyncState?,
    val vanishedIds: List<UnifiedMessageId> = emptyList()
)

internal interface MailProtocolAdapter {
    val accountId: String
    val protocol: MailProtocol
    val imapClient: MailClient?
        get() = null
    val jmapClient: JmapClient?
        get() = null

    suspend fun connect()

    /** Verifies the outgoing server (connect + auth, nothing sent). No-op for protocols without one. */
    suspend fun checkSmtp() {}
    suspend fun refreshMailboxes(): List<UnifiedMailbox>
    suspend fun syncMailbox(
        mailboxId: String,
        mode: SyncMode,
        previousState: UnifiedSyncState?
    ): MailboxSyncPayload

    suspend fun search(request: UnifiedSearchRequest): List<UnifiedMessageSummary>
    suspend fun getMessage(
        messageId: UnifiedMessageId,
        cryptoVerification: CryptoVerificationOptions? = null,
        cryptoDecryption: CryptoDecryptionOptions? = null
    ): UnifiedMessageBody
    fun streamAttachmentChunks(messageId: UnifiedMessageId, attachment: UnifiedAttachment): Flow<UnifiedAttachmentChunk>
    suspend fun markRead(messageIds: List<UnifiedMessageId>, read: Boolean)
    suspend fun flag(messageIds: List<UnifiedMessageId>, flag: UnifiedFlag, enabled: Boolean)
    suspend fun move(messageIds: List<UnifiedMessageId>, targetMailboxId: String)
    suspend fun delete(messageIds: List<UnifiedMessageId>, expunge: Boolean)
    suspend fun send(request: UnifiedSendRequest): UnifiedSendResult
    suspend fun saveDraft(request: UnifiedSendRequest): UnifiedDraftResult
    suspend fun replayOfflineQueue(maxOperations: Int): OfflineReplayResult
    suspend fun close()
}
