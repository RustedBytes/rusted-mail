package dev.mailjni.manager

import dev.mailjni.Credential
import dev.mailjni.CryptoTrustRecord
import dev.mailjni.CryptoTrustRecordListRequest
import dev.mailjni.CryptoDecryptionOptions
import dev.mailjni.CryptoVerificationOptions
import dev.mailjni.JmapClient
import dev.mailjni.MailClient
import dev.mailjni.OfflineOperation
import dev.mailjni.OfflineOperationRequest
import dev.mailjni.OfflineOperationStatus
import dev.mailjni.OfflineReplayResult
import kotlinx.coroutines.flow.Flow

interface MailAccountRepository {
    fun observeAccounts(): Flow<List<MailAccountProfile>>
    suspend fun getAccount(accountId: String): MailAccountProfile?
    suspend fun upsertAccount(profile: MailAccountProfile)
    suspend fun deleteAccount(accountId: String)
}

interface MailStateStore {
    fun observeMailboxes(accountId: String): Flow<List<UnifiedMailbox>>
    fun observeMessages(accountId: String, mailboxId: String): Flow<List<UnifiedMessageSummary>>
    suspend fun upsertMailboxes(accountId: String, mailboxes: List<UnifiedMailbox>)
    suspend fun upsertMessages(accountId: String, mailboxId: String, messages: List<UnifiedMessageSummary>)
    suspend fun removeMessages(accountId: String, mailboxId: String, ids: List<UnifiedMessageId>) {}
    suspend fun saveSyncState(accountId: String, mailboxId: String, state: UnifiedSyncState)
    suspend fun getSyncState(accountId: String, mailboxId: String): UnifiedSyncState?
}

interface MailCredentialProvider {
    suspend fun credentialFor(accountId: String): Credential
    suspend fun refreshOAuthToken(accountId: String): String?
}

interface ManagedMailAccount {
    val accountId: String

    fun observeState(): Flow<AccountConnectionState>
    fun observeMailboxes(): Flow<List<UnifiedMailbox>>
    fun observeMessages(mailboxId: String): Flow<List<UnifiedMessageSummary>>

    suspend fun connect(): AccountConnectionState

    /**
     * Connects like [connect] and additionally verifies the outgoing (SMTP) server
     * when the account has one configured. Nothing is sent.
     */
    suspend fun checkConnection(): AccountConnectionState
    suspend fun refreshMailboxes(): List<UnifiedMailbox>
    suspend fun syncMailbox(mailboxId: String, mode: SyncMode = SyncMode.Incremental)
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
    suspend fun delete(messageIds: List<UnifiedMessageId>, expunge: Boolean = false)
    suspend fun send(request: UnifiedSendRequest): UnifiedSendResult
    suspend fun saveDraft(request: UnifiedSendRequest): UnifiedDraftResult
    suspend fun enqueueOfflineOperation(request: OfflineOperationRequest): OfflineOperation
    suspend fun enqueueOfflineSend(request: UnifiedSendRequest): OfflineOperation
    suspend fun enqueueOfflineDraft(request: UnifiedSendRequest): OfflineOperation
    suspend fun offlineOperations(status: OfflineOperationStatus? = OfflineOperationStatus.PENDING): List<OfflineOperation>
    suspend fun upsertCryptoTrustRecord(record: CryptoTrustRecord)
    suspend fun listCryptoTrustRecords(request: CryptoTrustRecordListRequest): List<CryptoTrustRecord>
    suspend fun deleteCryptoTrustRecord(recordId: String)
    suspend fun replayOfflineQueue(maxOperations: Int = 50): OfflineReplayResult

    /**
     * Returns the raw IMAP/SMTP client only when MailManager was constructed with
     * exposeNativeClients = true. Prefer manager methods so account ownership checks
     * continue to mediate operations.
     */
    fun imapClientOrNull(): MailClient?

    /**
     * Returns the raw JMAP client only when MailManager was constructed with
     * exposeNativeClients = true. Prefer manager methods so account ownership checks
     * continue to mediate operations.
     */
    fun jmapClientOrNull(): JmapClient?
    suspend fun close()
}
