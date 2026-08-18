package dev.mailjni.manager

import dev.mailjni.AccountConfig
import dev.mailjni.AttachmentChunkRequest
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
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

internal class ImapSmtpAdapter(
    private val profile: MailAccountProfile,
    private val config: MailProtocolConfig.ImapSmtp,
    private val credentialProvider: MailCredentialProvider,
    private val runtimeConfig: RuntimeConfig
) : MailProtocolAdapter {
    private var client: MailClient? = null

    override val accountId: String = profile.id
    override val protocol: MailProtocol = MailProtocol.IMAP
    override val imapClient: MailClient?
        get() = client

    override suspend fun connect() {
        if (client != null) {
            return
        }

        MailClient.init(runtimeConfig.copy(localStorePath = profile.localStorePath ?: runtimeConfig.localStorePath))
        val credential = credentialProvider.credentialFor(profile.id)
        client = openWithCredential(credential)
    }

    override suspend fun checkSmtp() {
        if (config.smtp == null) {
            return
        }
        requireClient()
        val credential = credentialProvider.credentialFor(profile.id)
        MailClient.checkSmtpConnection(
            AccountConfig(
                email = profile.email,
                username = config.username,
                credential = credential,
                imap = config.imap,
                smtp = config.smtp
            )
        )
    }

    override suspend fun refreshMailboxes(): List<UnifiedMailbox> {
        val mailboxes = requireClient().listMailboxes()
        return mailboxes.map { it.toUnifiedMailbox() }
    }

    override suspend fun syncMailbox(
        mailboxId: String,
        mode: SyncMode,
        previousState: UnifiedSyncState?
    ): MailboxSyncPayload {
        val client = requireClient()
        val sync = client.syncMailbox(
            SyncRequest(
                mailbox = mailboxId,
                knownUidValidity = previousState.takeIf { mode == SyncMode.Incremental }?.uidValidity,
                lastUid = previousState.takeIf { mode == SyncMode.Incremental }?.uidNext?.minus(1),
                lastModSeq = previousState.takeIf { mode == SyncMode.Incremental }?.highestModSeq,
                knownUidSet = previousState.takeIf { mode == SyncMode.Incremental }?.knownUidSet.orEmpty()
            )
        )

        val messages = when (mode) {
            SyncMode.Full -> client.fetchMessages(
                FetchQuery(mailbox = mailboxId, uidSet = "1:*", limit = DEFAULT_SYNC_LIMIT)
            )
            SyncMode.Incremental -> {
                val changedUids = (sync.newUids + sync.changedUids).distinct()
                if (changedUids.isEmpty()) {
                    emptyList()
                } else {
                    client.fetchMessages(
                        FetchQuery(
                            mailbox = mailboxId,
                            uidSet = changedUids.joinToString(","),
                            limit = changedUids.size.coerceAtLeast(1)
                        )
                    )
                }
            }
        }.map { it.toUnifiedMessageSummary(profile.id, mailboxId) }

        val knownUidSet = when {
            mode == SyncMode.Full && (sync.newUids + sync.changedUids).isNotEmpty() ->
                (sync.newUids + sync.changedUids).distinct().sorted().joinToString(",")
            mode == SyncMode.Full && messages.isNotEmpty() ->
                messages.map { it.id.raw }.joinToString(",")
            else -> mergeUidSet(
                previousState?.knownUidSet.orEmpty(),
                sync.newUids + sync.changedUids,
                sync.vanishedUids
            )
        }

        val vanishedUids = when (mode) {
            SyncMode.Incremental -> sync.vanishedUids.map { it.toString() }
            SyncMode.Full -> {
                // On a full sync the server-side UID list is authoritative: anything we knew
                // about that is no longer reported has been removed on the server.
                val serverUids = (sync.newUids + sync.changedUids).map { it.toString() }.toSet()
                if (serverUids.isEmpty()) {
                    emptyList()
                } else {
                    previousState?.knownUidSet.orEmpty()
                        .split(',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && it !in serverUids }
                }
            }
        }

        return MailboxSyncPayload(
            messages = messages,
            vanishedIds = vanishedUids.map { UnifiedMessageId(profile.id, mailboxId, it, MailProtocol.IMAP) },
            state = UnifiedSyncState(
                accountId = profile.id,
                mailboxId = mailboxId,
                protocol = MailProtocol.IMAP,
                uidValidity = sync.uidValidity,
                uidNext = sync.uidNext,
                highestModSeq = sync.highestModSeq,
                knownUidSet = knownUidSet
            )
        )
    }

    override suspend fun search(request: UnifiedSearchRequest): List<UnifiedMessageSummary> {
        val client = requireClient()
        val mailboxId = request.mailboxId ?: "INBOX"
        val uids = client.search(request.toImapSearchRequest(mailboxId)).take(request.limit.coerceAtLeast(0))
        if (uids.isEmpty()) {
            return emptyList()
        }

        return client.fetchMessages(
            FetchQuery(
                mailbox = mailboxId,
                uidSet = uids.joinToString(","),
                limit = uids.size
            )
        ).map { it.toUnifiedMessageSummary(profile.id, mailboxId) }
    }

    override suspend fun getMessage(
        messageId: UnifiedMessageId,
        cryptoVerification: CryptoVerificationOptions?,
        cryptoDecryption: CryptoDecryptionOptions?
    ): UnifiedMessageBody {
        messageId.requireProtocol(MailProtocol.IMAP, profile.id)
        val uid = messageId.raw.toLongOrNull()
            ?: throw MailManagerException.invalidRequest("IMAP message id must contain a numeric UID")
        return requireClient()
            .fetchMessageBody(
                uid,
                BodyOptions(
                    mailbox = messageId.mailboxId,
                    cryptoVerification = cryptoVerification,
                    cryptoDecryption = cryptoDecryption
                )
            )
            .toUnifiedMessageBody(profile.id, messageId.mailboxId)
    }

    override fun streamAttachmentChunks(
        messageId: UnifiedMessageId,
        attachment: UnifiedAttachment
    ): Flow<UnifiedAttachmentChunk> {
        messageId.requireProtocol(MailProtocol.IMAP, profile.id)
        val uid = messageId.raw.toLongOrNull()
            ?: throw MailManagerException.invalidRequest("IMAP message id must contain a numeric UID")
        val index = attachment.id?.toIntOrNull()
            ?: throw MailManagerException.invalidRequest("IMAP attachment id must contain a numeric part index")
        return requireClient()
            .streamAttachmentChunks(
                uid = uid,
                index = index,
                request = AttachmentChunkRequest(mailbox = messageId.mailboxId)
            )
            .map { it.toUnifiedAttachmentChunk() }
    }

    override suspend fun markRead(messageIds: List<UnifiedMessageId>, read: Boolean) {
        messageIds.groupUidSets(MailProtocol.IMAP, profile.id).forEach { (mailboxId, uidSet) ->
            requireClient().markRead(uidSet, read, mailboxId)
        }
    }

    override suspend fun flag(messageIds: List<UnifiedMessageId>, flag: UnifiedFlag, enabled: Boolean) {
        messageIds.groupUidSets(MailProtocol.IMAP, profile.id).forEach { (mailboxId, uidSet) ->
            requireClient().flag(uidSet, flag.imapName, enabled, mailboxId)
        }
    }

    override suspend fun move(messageIds: List<UnifiedMessageId>, targetMailboxId: String) {
        messageIds.groupUidSets(MailProtocol.IMAP, profile.id).forEach { (mailboxId, uidSet) ->
            requireClient().move(uidSet, targetMailboxId, mailboxId)
        }
    }

    override suspend fun delete(messageIds: List<UnifiedMessageId>, expunge: Boolean) {
        messageIds.groupUidSets(MailProtocol.IMAP, profile.id).forEach { (mailboxId, uidSet) ->
            requireClient().delete(uidSet, expunge, mailboxId)
        }
    }

    override suspend fun send(request: UnifiedSendRequest): UnifiedSendResult {
        val result = requireClient().send(request.toSendRequest())
        return UnifiedSendResult(
            accountId = profile.id,
            protocol = MailProtocol.IMAP,
            accepted = result.accepted,
            response = result.response
        )
    }

    override suspend fun saveDraft(request: UnifiedSendRequest): UnifiedDraftResult {
        val result = requireClient().saveDraft(request.toSendRequest())
        return UnifiedDraftResult(
            accountId = profile.id,
            protocol = MailProtocol.IMAP,
            mailboxId = result.mailbox,
            appended = result.appended,
            response = result.response
        )
    }

    override suspend fun replayOfflineQueue(maxOperations: Int): OfflineReplayResult =
        requireClient().replayOfflineQueue(profile.id, maxOperations)

    override suspend fun close() {
        client?.close()
        client = null
    }

    private suspend fun openWithCredential(credential: Credential): MailClient {
        val account = AccountConfig(
            email = profile.email,
            username = config.username,
            credential = credential,
            imap = config.imap,
            smtp = config.smtp
        )

        return try {
            MailClient.open(account)
        } catch (error: MailError) {
            val refreshedToken = credentialProvider.refreshOAuthToken(profile.id)
            if (refreshedToken != null && error.code == MailErrorCode.AUTH) {
                MailClient.open(account.copy(credential = Credential.OAuth(refreshedToken)))
            } else {
                throw error
            }
        }
    }

    private fun requireClient(): MailClient =
        client ?: throw MailManagerException.invalidRequest("Account ${profile.id} is not connected")

    private companion object {
        const val DEFAULT_SYNC_LIMIT = 250
    }
}
