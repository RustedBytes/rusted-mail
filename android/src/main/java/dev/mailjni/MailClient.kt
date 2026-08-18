package dev.mailjni

import java.io.File
import kotlin.coroutines.Continuation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive

class MailClient private constructor(private val sessionId: Long) {
    suspend fun listMailboxes(): List<Mailbox> =
        call(MailNative::listMailboxes, MailJson::mailboxes)

    suspend fun listSubscribedMailboxes(): List<Mailbox> =
        call(MailNative::listSubscribedMailboxes, MailJson::mailboxes)

    suspend fun discoverSpecialFolders(): SpecialFolders =
        call(MailNative::discoverSpecialFolders, MailJson::specialFolders)

    suspend fun capabilities(refresh: Boolean = false): ImapCapabilities =
        call(
            start = { continuation -> MailNative.capabilities(sessionId, refresh, continuation) },
            parse = MailJson::capabilities
        )

    suspend fun namespace(): ImapNamespace =
        call(MailNative::namespace, MailJson::namespace)

    suspend fun mailboxStats(mailbox: String = "INBOX"): MailboxStats =
        call(
            start = { continuation -> MailNative.mailboxStats(sessionId, mailbox, continuation) },
            parse = MailJson::mailboxStats
        )

    suspend fun syncMailbox(request: SyncRequest = SyncRequest()): SyncResult =
        call(
            start = { continuation -> MailNative.syncMailbox(sessionId, MailJson.syncRequest(request), continuation) },
            parse = MailJson::syncResult
        )

    suspend fun mailboxQuota(mailbox: String = "INBOX"): MailboxQuota =
        call(
            start = { continuation -> MailNative.mailboxQuota(sessionId, mailbox, continuation) },
            parse = MailJson::mailboxQuota
        )

    suspend fun selectMailbox(mailbox: String, readOnly: Boolean = true): MailboxStatus =
        call(
            start = { continuation -> MailNative.selectMailbox(sessionId, mailbox, readOnly, continuation) },
            parse = MailJson::mailboxStatus
        )

    suspend fun createMailbox(mailbox: String) {
        call(
            start = { continuation -> MailNative.createMailbox(sessionId, mailbox, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun deleteMailbox(mailbox: String) {
        call(
            start = { continuation -> MailNative.deleteMailbox(sessionId, mailbox, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun renameMailbox(fromMailbox: String, toMailbox: String) {
        call(
            start = { continuation ->
                MailNative.renameMailbox(sessionId, fromMailbox, toMailbox, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun subscribeMailbox(mailbox: String, subscribed: Boolean = true) {
        call(
            start = { continuation ->
                MailNative.subscribeMailbox(sessionId, mailbox, subscribed, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun fetchMessages(query: FetchQuery = FetchQuery()): List<MessageSummary> =
        call(
            start = { continuation -> MailNative.fetchMessages(sessionId, MailJson.fetchQuery(query), continuation) },
            parse = MailJson::summaries
        )

    suspend fun fetchMessageBody(uid: Long, options: BodyOptions = BodyOptions()): MessageBody =
        call(
            start = { continuation -> MailNative.fetchMessageBody(sessionId, uid, MailJson.bodyOptions(options), continuation) },
            parse = MailJson::body
        )

    suspend fun fetchAttachment(uid: Long, index: Int, options: BodyOptions = BodyOptions()): AttachmentData =
        call(
            start = { continuation ->
                MailNative.fetchAttachment(sessionId, uid, index.toLong(), MailJson.bodyOptions(options), continuation)
            },
            parse = MailJson::attachmentData
        )

    suspend fun fetchAttachmentChunk(
        uid: Long,
        index: Int,
        request: AttachmentChunkRequest = AttachmentChunkRequest()
    ): AttachmentChunk =
        call(
            start = { continuation ->
                MailNative.fetchAttachmentChunk(
                    sessionId,
                    uid,
                    index.toLong(),
                    MailJson.attachmentChunkRequest(request),
                    continuation
                )
            },
            parse = MailJson::attachmentChunk
        )

    fun streamAttachmentChunks(
        uid: Long,
        index: Int,
        request: AttachmentChunkRequest = AttachmentChunkRequest()
    ): Flow<AttachmentChunk> = flow {
        require(request.length > 0) { "length must be greater than 0" }
        require(request.offset >= 0) { "offset must be greater than or equal to 0" }

        var offset = request.offset
        while (currentCoroutineContext().isActive) {
            val chunk = fetchAttachmentChunk(uid, index, request.copy(offset = offset))
            emit(chunk)

            if (chunk.eof) {
                break
            }

            val nextOffset = chunk.offset.toLong() + chunk.length.toLong()
            check(nextOffset > offset) { "attachment chunk did not advance" }
            check(nextOffset <= Int.MAX_VALUE) { "attachment offset exceeded Int.MAX_VALUE" }
            offset = nextOffset.toInt()
        }
    }

    suspend fun search(request: SearchRequest): List<Long> =
        call(
            start = { continuation -> MailNative.search(sessionId, MailJson.searchRequest(request), continuation) },
            parse = MailJson::uidList
        )

    suspend fun sortedSearch(request: SortRequest): List<Long> =
        call(
            start = { continuation -> MailNative.sortedSearch(sessionId, MailJson.sortRequest(request), continuation) },
            parse = MailJson::uidList
        )

    suspend fun thread(request: ThreadRequest): List<MessageThread> =
        call(
            start = { continuation -> MailNative.thread(sessionId, MailJson.threadRequest(request), continuation) },
            parse = MailJson::threads
        )

    suspend fun waitForMailboxChanges(request: IdleRequest = IdleRequest()): MailboxChanges =
        call(
            start = { continuation ->
                MailNative.waitForMailboxChanges(sessionId, MailJson.idleRequest(request), continuation)
            },
            parse = MailJson::mailboxChanges
        )

    fun watchMailboxChanges(request: IdleRequest = IdleRequest()): Flow<MailboxChanges> = flow {
        require(request.timeoutMs > 0) { "timeoutMs must be greater than 0" }
        require(request.maxEvents > 0) { "maxEvents must be greater than 0" }
        while (currentCoroutineContext().isActive) {
            emit(waitForMailboxChanges(request))
        }
    }

    fun watchMailboxEvents(request: IdleRequest = IdleRequest()): Flow<MailboxChangeEvent> = flow {
        watchMailboxChanges(request).collect { changes ->
            changes.events.forEach { event -> emit(event) }
        }
    }

    suspend fun markRead(uidSet: String, read: Boolean, mailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.markRead(sessionId, MailJson.uidSet(uidSet, mailbox), read, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun flag(uidSet: String, flag: String, enabled: Boolean, mailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.flag(sessionId, MailJson.uidSet(uidSet, mailbox), flag, enabled, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun flag(uidSet: String, flag: MessageFlag, enabled: Boolean, mailbox: String = "INBOX") {
        flag(uidSet, flag.imapName, enabled, mailbox)
    }

    suspend fun markStarred(uidSet: String, starred: Boolean, mailbox: String = "INBOX") {
        flag(uidSet, MessageFlag.FLAGGED, starred, mailbox)
    }

    suspend fun markAnswered(uidSet: String, answered: Boolean, mailbox: String = "INBOX") {
        flag(uidSet, MessageFlag.ANSWERED, answered, mailbox)
    }

    suspend fun markDeleted(uidSet: String, deleted: Boolean, mailbox: String = "INBOX") {
        flag(uidSet, MessageFlag.DELETED, deleted, mailbox)
    }

    suspend fun markDraft(uidSet: String, draft: Boolean, mailbox: String = "INBOX") {
        flag(uidSet, MessageFlag.DRAFT, draft, mailbox)
    }

    suspend fun move(uidSet: String, targetMailbox: String, sourceMailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.move(sessionId, MailJson.uidSet(uidSet, sourceMailbox), targetMailbox, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun copy(uidSet: String, targetMailbox: String, sourceMailbox: String = "INBOX"): CopyResult =
        call(
            start = { continuation -> MailNative.copy(sessionId, MailJson.uidSet(uidSet, sourceMailbox), targetMailbox, continuation) },
            parse = MailJson::copyResult
        )

    suspend fun archive(uidSet: String, sourceMailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.archive(sessionId, MailJson.uidSet(uidSet, sourceMailbox), continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun markSpam(uidSet: String, sourceMailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.markSpam(sessionId, MailJson.uidSet(uidSet, sourceMailbox), continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun moveToTrash(uidSet: String, sourceMailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.moveToTrash(sessionId, MailJson.uidSet(uidSet, sourceMailbox), continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun delete(uidSet: String, expunge: Boolean = false, mailbox: String = "INBOX") {
        call(
            start = { continuation -> MailNative.delete(sessionId, MailJson.uidSet(uidSet, mailbox), expunge, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun expunge() {
        call(MailNative::expunge, MailJson::unit)
    }

    suspend fun send(request: SendRequest): SendResult =
        call(
            start = { continuation -> MailNative.send(sessionId, MailJson.sendRequest(request), continuation) },
            parse = MailJson::sendResult
        )

    suspend fun sendReply(request: ReplyRequest): SendResult =
        call(
            start = { continuation -> MailNative.sendReply(sessionId, MailJson.replyRequest(request), continuation) },
            parse = MailJson::sendResult
        )

    suspend fun sendForward(request: ForwardRequest): SendResult =
        call(
            start = { continuation -> MailNative.sendForward(sessionId, MailJson.forwardRequest(request), continuation) },
            parse = MailJson::sendResult
        )

    suspend fun sendAndSave(request: SendRequest): SendAndSaveResult =
        call(
            start = { continuation -> MailNative.sendAndSave(sessionId, MailJson.sendRequest(request), continuation) },
            parse = MailJson::sendAndSaveResult
        )

    suspend fun sendReplyAndSave(request: ReplyRequest): SendAndSaveResult =
        call(
            start = { continuation -> MailNative.sendReplyAndSave(sessionId, MailJson.replyRequest(request), continuation) },
            parse = MailJson::sendAndSaveResult
        )

    suspend fun sendForwardAndSave(request: ForwardRequest): SendAndSaveResult =
        call(
            start = { continuation -> MailNative.sendForwardAndSave(sessionId, MailJson.forwardRequest(request), continuation) },
            parse = MailJson::sendAndSaveResult
        )

    suspend fun saveDraft(request: SendRequest): SaveDraftResult =
        call(
            start = { continuation -> MailNative.saveDraft(sessionId, MailJson.sendRequest(request), continuation) },
            parse = MailJson::saveDraftResult
        )

    suspend fun saveReplyDraft(request: ReplyRequest): SaveDraftResult =
        call(
            start = { continuation -> MailNative.saveReplyDraft(sessionId, MailJson.replyRequest(request), continuation) },
            parse = MailJson::saveDraftResult
        )

    suspend fun saveForwardDraft(request: ForwardRequest): SaveDraftResult =
        call(
            start = { continuation -> MailNative.saveForwardDraft(sessionId, MailJson.forwardRequest(request), continuation) },
            parse = MailJson::saveDraftResult
        )

    suspend fun replayOfflineQueue(accountId: String, maxOperations: Int = 50): OfflineReplayResult =
        call(
            start = { continuation ->
                MailNative.offlineReplayQueue(sessionId, accountId, maxOperations.toLong(), continuation)
            },
            parse = MailJson::offlineReplayResult
        )

    suspend fun close() {
        call(MailNative::closeSession, MailJson::unit)
    }

    private suspend fun <T> call(
        start: (Continuation<String>) -> Long,
        parse: (String) -> T
    ): T = nativeCall(start, parse)

    private suspend fun <T> call(
        native: (Long, Continuation<String>) -> Long,
        parse: (String) -> T
    ): T = nativeCall(
        start = { continuation -> native(sessionId, continuation) },
        parse = parse
    )

    companion object {
        suspend fun init(config: RuntimeConfig = RuntimeConfig()) {
            nativeCall(
                start = { continuation -> MailNative.init(MailJson.runtimeConfig(config), continuation) },
                parse = MailJson::unit
            )
        }

        suspend fun initWithAppPrivateStore(config: RuntimeConfig = RuntimeConfig(), vararg appPrivateRoots: File) {
            init(config.requireAppPrivateLocalStorePath(*appPrivateRoots))
        }

        suspend fun providerPreset(emailOrDomain: String): ProviderPreset =
            nativeCall(
                start = { continuation -> MailNative.providerPreset(emailOrDomain, continuation) },
                parse = MailJson::providerPreset
            )

        suspend fun autodiscoverProvider(emailOrDomain: String): ProviderDiscovery =
            nativeCall(
                start = { continuation -> MailNative.autodiscoverProvider(emailOrDomain, continuation) },
                parse = MailJson::providerDiscovery
            )

        suspend fun localUpsertMessages(accountId: String, messages: List<LocalMessageRecord>) {
            MailStoreClient.localUpsertMessages(accountId, messages)
        }

        suspend fun localSearchMessages(request: LocalSearchRequest): List<LocalMessageRecord> =
            MailStoreClient.localSearchMessages(request)

        suspend fun localGetMessage(accountId: String, mailbox: String, uid: Long): LocalMessageRecord =
            MailStoreClient.localGetMessage(accountId, mailbox, uid)

        suspend fun localDeleteMessage(accountId: String, mailbox: String, uid: Long) {
            MailStoreClient.localDeleteMessage(accountId, mailbox, uid)
        }

        suspend fun localSaveMailboxState(state: LocalMailboxState) {
            MailStoreClient.localSaveMailboxState(state)
        }

        suspend fun localGetMailboxState(accountId: String, mailbox: String = "INBOX"): LocalMailboxState =
            MailStoreClient.localGetMailboxState(accountId, mailbox)

        suspend fun enqueueOfflineOperation(request: OfflineOperationRequest): OfflineOperation =
            MailStoreClient.enqueueOfflineOperation(request)

        suspend fun enqueueOfflineSend(
            accountId: String,
            request: SendRequest,
            baseUidValidity: Long? = null,
            baseModSeq: Long? = null
        ): OfflineOperation = MailStoreClient.enqueueOfflineSend(
            accountId = accountId,
            request = request,
            baseUidValidity = baseUidValidity,
            baseModSeq = baseModSeq
        )

        suspend fun enqueueOfflineDraft(
            accountId: String,
            request: SendRequest,
            baseUidValidity: Long? = null,
            baseModSeq: Long? = null
        ): OfflineOperation = MailStoreClient.enqueueOfflineDraft(
            accountId = accountId,
            request = request,
            baseUidValidity = baseUidValidity,
            baseModSeq = baseModSeq
        )

        suspend fun offlineOperations(
            accountId: String,
            status: OfflineOperationStatus? = null
        ): List<OfflineOperation> =
            MailStoreClient.offlineOperations(accountId, status)

        fun setLogger(logger: MailLogger?) {
            MailNative.setLogger(logger)
        }

        fun setStructuredLogger(logger: ((MailLogEvent) -> Unit)?) {
            val callback = logger
            if (callback == null) {
                clearLogger()
            } else {
                setLogger { eventJson -> callback(MailLogEvent.parse(eventJson)) }
            }
        }

        fun clearLogger() {
            MailNative.clearLogger()
        }

        fun setLogLevel(level: String?) {
            MailNative.setLogLevel(level)
        }

        fun setOAuthTokenProvider(provider: MailOAuthTokenProvider?) {
            MailNative.setOAuthTokenProvider(provider)
        }

        fun clearOAuthTokenProvider() {
            MailNative.clearOAuthTokenProvider()
        }

        suspend fun open(account: AccountConfig): MailClient {
            val sessionId = nativeCall(
                start = { continuation -> MailNative.openSession(MailJson.account(account), continuation) },
                parse = MailJson::openSessionId
            )
            return MailClient(sessionId)
        }

        /** Connects and authenticates against the account's SMTP server without sending anything. */
        suspend fun checkSmtpConnection(account: AccountConfig) {
            nativeCall(
                start = { continuation -> MailNative.checkSmtpConnection(MailJson.account(account), continuation) },
                parse = MailJson::unit
            )
        }
    }
}
