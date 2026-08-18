package dev.mailjni.e2e

import dev.mailjni.BodyOptions
import dev.mailjni.Credential
import dev.mailjni.FetchQuery
import dev.mailjni.MailClient
import dev.mailjni.MessageFlag
import dev.mailjni.SearchRequest
import dev.mailjni.manager.AccountConnectionState
import dev.mailjni.manager.MailAccountProfile
import dev.mailjni.manager.MailAccountRepository
import dev.mailjni.manager.MailCredentialProvider
import dev.mailjni.manager.MailManager
import dev.mailjni.manager.MailProtocol
import dev.mailjni.manager.MailStateStore
import dev.mailjni.manager.SyncMode
import dev.mailjni.manager.UnifiedFlag
import dev.mailjni.manager.UnifiedMailbox
import dev.mailjni.manager.UnifiedMailboxRole
import dev.mailjni.manager.UnifiedMessageId
import dev.mailjni.manager.UnifiedMessageSummary
import dev.mailjni.manager.UnifiedSearchRequest
import dev.mailjni.manager.UnifiedSendRequest
import dev.mailjni.manager.UnifiedSyncState
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LiveMailManagerE2ETest {
    @Test
    fun liveManagerSyncSendReadAndMutateTestMessages() = runBlocking {
        val live = LiveMailEnvironment.fromEnvironment()
        withTimeout(180_000) {
            val repository = LiveAccountRepository(live.managerProfile)
            val stateStore = LiveStateStore()
            val manager = MailManager(
                accountRepository = repository,
                stateStore = stateStore,
                credentialProvider = LiveCredentialProvider(live.password),
                runtimeConfig = live.runtimeConfig,
                exposeNativeClients = true
            )
            val account = manager.account(live.accountId)

            try {
                val connection = account.checkConnection()
                assertTrue(connection.toString(), connection is AccountConnectionState.Connected)

                val mailboxes = account.refreshMailboxes()
                assertFalse(mailboxes.isEmpty())
                assertEquals(mailboxes, account.observeMailboxes().first())
                val inbox = mailboxes.first { it.role == UnifiedMailboxRole.INBOX }

                account.syncMailbox(inbox.id, SyncMode.Full)
                val observedInbox = account.observeMessages(inbox.id).first()
                assertFalse("Full sync should publish Inbox messages", observedInbox.isEmpty())

                account.syncMailbox(inbox.id, SyncMode.Incremental)
                val searched = account.search(UnifiedSearchRequest(mailboxId = inbox.id, limit = 5))
                assertFalse("Manager search should return Inbox summaries", searched.isEmpty())
                val body = account.getMessage(searched.first().id)
                assertEquals(searched.first().id, body.id)

                val subject = live.uniqueSubject("Mail JNI Kotlin manager E2E")
                val sent = account.send(
                    UnifiedSendRequest(
                        from = live.email,
                        to = listOf(live.email),
                        subject = subject,
                        text = "Message created by Kotlin manager E2E test."
                    )
                )
                assertTrue(sent.response, sent.accepted)

                val delivered = pollManagerSearch(account, inbox.id, subject)
                assertFalse("Manager should find the SMTP-delivered test message", delivered.isEmpty())
                val deliveredMessage = delivered.first()
                val deliveredBody = account.getMessage(deliveredMessage.id)
                assertTrue(deliveredBody.subject.orEmpty().contains(subject))

                account.markRead(listOf(deliveredMessage.id), read = true)
                account.flag(listOf(deliveredMessage.id), UnifiedFlag.FLAGGED, enabled = true)
                account.flag(listOf(deliveredMessage.id), UnifiedFlag.FLAGGED, enabled = false)

                val drafts = mailboxes.firstOrNull { it.role == UnifiedMailboxRole.DRAFTS }
                if (drafts != null) {
                    val draftSubject = live.uniqueSubject("Mail JNI Kotlin manager draft E2E")
                    val draft = account.saveDraft(
                        UnifiedSendRequest(
                            from = live.email,
                            to = listOf(live.email),
                            subject = draftSubject,
                            text = "Draft created by Kotlin manager E2E test."
                        )
                    )
                    assertTrue(draft.response, draft.appended)
                    val draftUids = pollNativeSearch(account.imapClientOrNull(), drafts.id, draftSubject)
                    cleanupCreatedMessages(account.imapClientOrNull(), drafts.id, draftUids)
                }

                cleanupCreatedMessages(account.imapClientOrNull(), inbox.id, delivered.map { it.id.raw.toInt() })
            } finally {
                manager.closeAll()
            }
        }
    }

    private suspend fun pollManagerSearch(
        account: dev.mailjni.manager.ManagedMailAccount,
        mailboxId: String,
        subject: String,
        attempts: Int = 12
    ): List<UnifiedMessageSummary> {
        repeat(attempts) {
            val found = account.search(UnifiedSearchRequest(mailboxId = mailboxId, subject = subject, limit = 10))
            if (found.isNotEmpty()) {
                return found
            }
            account.syncMailbox(mailboxId, SyncMode.Incremental)
            delay(2_500)
        }
        return emptyList()
    }

    private suspend fun pollNativeSearch(
        client: MailClient?,
        mailbox: String,
        subject: String,
        attempts: Int = 12
    ): List<Int> {
        if (client == null) return emptyList()
        repeat(attempts) {
            val found = client.search(SearchRequest(mailbox = mailbox, subject = subject))
            if (found.isNotEmpty()) {
                return found.map { it.toInt() }
            }
            delay(2_500)
        }
        return emptyList()
    }

    private suspend fun cleanupCreatedMessages(client: MailClient?, mailbox: String, uids: List<Int>) {
        if (client == null || uids.isEmpty()) return
        runCatching {
            client.delete(uids.joinToString(","), expunge = true, mailbox = mailbox)
        }
    }
}

private class LiveAccountRepository(
    private val profile: MailAccountProfile
) : MailAccountRepository {
    private val accounts = MutableStateFlow(listOf(profile))

    override fun observeAccounts(): Flow<List<MailAccountProfile>> = accounts

    override suspend fun getAccount(accountId: String): MailAccountProfile? =
        accounts.value.firstOrNull { it.id == accountId }

    override suspend fun upsertAccount(profile: MailAccountProfile) {
        accounts.value = accounts.value.filterNot { it.id == profile.id } + profile
    }

    override suspend fun deleteAccount(accountId: String) {
        accounts.value = accounts.value.filterNot { it.id == accountId }
    }
}

private class LiveCredentialProvider(
    private val password: String
) : MailCredentialProvider {
    override suspend fun credentialFor(accountId: String): Credential =
        Credential.Password(password)

    override suspend fun refreshOAuthToken(accountId: String): String? = null
}

private class LiveStateStore : MailStateStore {
    private val mailboxFlows = mutableMapOf<String, MutableStateFlow<List<UnifiedMailbox>>>()
    private val messageFlows = mutableMapOf<Pair<String, String>, MutableStateFlow<List<UnifiedMessageSummary>>>()
    private val syncStates = mutableMapOf<Pair<String, String>, UnifiedSyncState>()

    override fun observeMailboxes(accountId: String): Flow<List<UnifiedMailbox>> =
        mailboxFlows.getOrPut(accountId) { MutableStateFlow(emptyList()) }

    override fun observeMessages(accountId: String, mailboxId: String): Flow<List<UnifiedMessageSummary>> =
        messageFlows.getOrPut(accountId to mailboxId) { MutableStateFlow(emptyList()) }

    override suspend fun upsertMailboxes(accountId: String, mailboxes: List<UnifiedMailbox>) {
        mailboxFlows.getOrPut(accountId) { MutableStateFlow(emptyList()) }.value = mailboxes
    }

    override suspend fun upsertMessages(
        accountId: String,
        mailboxId: String,
        messages: List<UnifiedMessageSummary>
    ) {
        val flow = messageFlows.getOrPut(accountId to mailboxId) { MutableStateFlow(emptyList()) }
        flow.value = (flow.value.associateBy { it.id } + messages.associateBy { it.id })
            .values
            .sortedByDescending { it.date }
    }

    override suspend fun removeMessages(accountId: String, mailboxId: String, ids: List<UnifiedMessageId>) {
        val flow = messageFlows.getOrPut(accountId to mailboxId) { MutableStateFlow(emptyList()) }
        val removed = ids.toSet()
        flow.value = flow.value.filterNot { it.id in removed }
    }

    override suspend fun saveSyncState(accountId: String, mailboxId: String, state: UnifiedSyncState) {
        syncStates[accountId to mailboxId] = state
    }

    override suspend fun getSyncState(accountId: String, mailboxId: String): UnifiedSyncState? =
        syncStates[accountId to mailboxId]
}
