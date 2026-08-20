package dev.mailjni

import kotlin.coroutines.Continuation

internal class MailNative private constructor() {
    companion object {
        init {
            System.loadLibrary("mail_jni")
        }

        @JvmStatic external fun init(configJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun providerPreset(emailOrDomain: String, continuation: Continuation<String>): Long
        @JvmStatic external fun autodiscoverProvider(emailOrDomain: String, continuation: Continuation<String>): Long
        @JvmStatic external fun localUpsertMessages(requestJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun localSearchMessages(requestJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun localGetMessage(
            accountId: String,
            mailbox: String,
            uid: Long,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun localDeleteMessage(
            accountId: String,
            mailbox: String,
            uid: Long,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun localSaveMailboxState(stateJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun localGetMailboxState(
            accountId: String,
            mailbox: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun storeUpsertAccount(requestJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun storeListAccounts(continuation: Continuation<String>): Long
        @JvmStatic external fun storeGetAccount(accountId: String, continuation: Continuation<String>): Long
        @JvmStatic external fun storeDeleteAccount(accountId: String, continuation: Continuation<String>): Long
        @JvmStatic external fun storeGetCredential(accountId: String, continuation: Continuation<String>): Long
        @JvmStatic external fun storeUpdateCredential(
            accountId: String,
            credentialJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun cryptoTrustUpsert(requestJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun cryptoTrustList(requestJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun cryptoTrustDelete(
            accountId: String,
            recordId: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun cryptoTrustPolicyUpsert(
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun cryptoTrustPolicyGet(accountId: String, continuation: Continuation<String>): Long
        @JvmStatic external fun cryptoTrustAnchorsImport(
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun storeSyncPush(continuation: Continuation<String>): Long
        @JvmStatic external fun storeSyncPull(continuation: Continuation<String>): Long
        @JvmStatic external fun storeSyncCheckpoint(continuation: Continuation<String>): Long
        @JvmStatic external fun tursoCloudRequest(
            configJson: String,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun offlineEnqueueOperation(
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun offlineListOperations(
            accountId: String,
            status: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun offlineReplayQueue(
            sessionId: Long,
            accountId: String,
            maxOperations: Long,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapOpenSession(configJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun jmapCloseSession(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun jmapSessionInfo(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun jmapRefreshSession(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun jmapListMailboxes(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapGetMailbox(
            sessionId: Long,
            mailboxId: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapCreateMailbox(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapRenameMailbox(
            sessionId: Long,
            mailboxId: String,
            name: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapDeleteMailbox(
            sessionId: Long,
            mailboxId: String,
            deleteEmails: Boolean,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapQueryEmails(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapGetEmail(
            sessionId: Long,
            emailId: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapImportEmail(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapSetEmailKeyword(
            sessionId: Long,
            emailId: String,
            keyword: String,
            enabled: Boolean,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapSetEmailKeywords(
            sessionId: Long,
            emailId: String,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapSetEmailMailboxes(
            sessionId: Long,
            emailId: String,
            requestJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun jmapDestroyEmail(
            sessionId: Long,
            emailId: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun pop3OpenSession(configJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3Capabilities(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3Status(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3List(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3Retrieve(
            sessionId: Long,
            sequenceNumber: Long,
            optionsJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun pop3RetrieveRaw(
            sessionId: Long,
            sequenceNumber: Long,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun pop3Delete(
            sessionId: Long,
            sequenceNumber: Long,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun pop3Reset(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3Noop(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun pop3CloseSession(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun openSession(accountJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun checkSmtpConnection(accountJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun closeSession(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun listMailboxes(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun listSubscribedMailboxes(
            sessionId: Long,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun discoverSpecialFolders(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun capabilities(
            sessionId: Long,
            refresh: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun namespace(
            sessionId: Long,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun mailboxStats(
            sessionId: Long,
            mailbox: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun syncMailbox(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun mailboxQuota(
            sessionId: Long,
            mailbox: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun selectMailbox(
            sessionId: Long,
            mailbox: String,
            readOnly: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun createMailbox(
            sessionId: Long,
            mailbox: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun deleteMailbox(
            sessionId: Long,
            mailbox: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun renameMailbox(
            sessionId: Long,
            fromMailbox: String,
            toMailbox: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun subscribeMailbox(
            sessionId: Long,
            mailbox: String,
            subscribed: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun fetchMessages(
            sessionId: Long,
            queryJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun fetchMessageBody(
            sessionId: Long,
            uid: Long,
            optionsJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun fetchAttachment(
            sessionId: Long,
            uid: Long,
            index: Long,
            optionsJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun fetchAttachmentChunk(
            sessionId: Long,
            uid: Long,
            index: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun search(sessionId: Long, queryJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun sortedSearch(
            sessionId: Long,
            queryJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun thread(sessionId: Long, queryJson: String, continuation: Continuation<String>): Long

        @JvmStatic external fun waitForMailboxChanges(
            sessionId: Long,
            requestJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun markRead(
            sessionId: Long,
            uidSetJson: String,
            read: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun flag(
            sessionId: Long,
            uidSetJson: String,
            flag: String,
            enabled: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun move(
            sessionId: Long,
            uidSetJson: String,
            targetMailbox: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun copy(
            sessionId: Long,
            uidSetJson: String,
            targetMailbox: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun archive(
            sessionId: Long,
            uidSetJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun markSpam(
            sessionId: Long,
            uidSetJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun moveToTrash(
            sessionId: Long,
            uidSetJson: String,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun delete(
            sessionId: Long,
            uidSetJson: String,
            expunge: Boolean,
            continuation: Continuation<String>
        ): Long

        @JvmStatic external fun expunge(sessionId: Long, continuation: Continuation<String>): Long
        @JvmStatic external fun send(sessionId: Long, sendJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun sendReply(sessionId: Long, replyJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun sendForward(sessionId: Long, forwardJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun sendAndSave(
            sessionId: Long,
            sendJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun sendReplyAndSave(
            sessionId: Long,
            replyJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun sendForwardAndSave(
            sessionId: Long,
            forwardJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun saveDraft(sessionId: Long, sendJson: String, continuation: Continuation<String>): Long
        @JvmStatic external fun saveReplyDraft(
            sessionId: Long,
            replyJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun saveForwardDraft(
            sessionId: Long,
            forwardJson: String,
            continuation: Continuation<String>
        ): Long
        @JvmStatic external fun cancel(operationId: Long): Boolean
        @JvmStatic external fun setLogger(logger: MailLogger?)
        @JvmStatic external fun clearLogger()
        @JvmStatic external fun setLogLevel(level: String?)
        @JvmStatic external fun setOAuthTokenProvider(provider: MailOAuthTokenProvider?)
        @JvmStatic external fun clearOAuthTokenProvider()
    }
}
