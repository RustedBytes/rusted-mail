package dev.mailjni.manager

import dev.mailjni.Credential
import dev.mailjni.CryptoKeyFormat
import dev.mailjni.CryptoKeyMaterial
import dev.mailjni.CryptoProtocol
import dev.mailjni.CryptoSignatureStatus
import dev.mailjni.CryptoSigner
import dev.mailjni.JmapEmail
import dev.mailjni.JmapEmailAddress
import dev.mailjni.JmapMailbox
import dev.mailjni.MailError
import dev.mailjni.MailErrorCode
import dev.mailjni.Mailbox
import dev.mailjni.MessageBody
import dev.mailjni.MessageCryptoStatus
import dev.mailjni.MessageSummary
import dev.mailjni.OutboundCrypto
import dev.mailjni.OutboundCryptoMode
import dev.mailjni.ServerConfig
import dev.mailjni.SpecialUse
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class MailManagerTest {
    @Test
    fun observeAccountsReflectsRepositoryUpdates() = runTest {
        val repository = FakeAccountRepository()
        val manager = MailManager(repository, FakeStateStore(), FakeCredentialProvider())
        val profile = imapProfile("account-1")

        manager.upsertAccount(profile)

        assertEquals(listOf(profile), manager.observeAccounts().first())
        assertEquals(profile, repository.getAccount("account-1"))
    }

    @Test
    fun removeAccountDeletesRepositoryEntry() = runTest {
        val repository = FakeAccountRepository()
        val manager = MailManager(repository, FakeStateStore(), FakeCredentialProvider())
        manager.upsertAccount(imapProfile("account-1"))

        manager.removeAccount("account-1")

        assertNull(repository.getAccount("account-1"))
        assertTrue(manager.observeAccounts().first().isEmpty())
    }

    @Test
    fun accountHandleObservesStateStoreFlows() = runTest {
        val stateStore = FakeStateStore()
        val manager = MailManager(FakeAccountRepository(), stateStore, FakeCredentialProvider())
        val mailbox = UnifiedMailbox(
            id = "INBOX",
            name = "INBOX",
            protocol = MailProtocol.IMAP,
            role = UnifiedMailboxRole.INBOX
        )
        val message = UnifiedMessageSummary(
            id = UnifiedMessageId("account-1", "INBOX", "42", MailProtocol.IMAP),
            subject = "Hello",
            read = true
        )

        stateStore.upsertMailboxes("account-1", listOf(mailbox))
        stateStore.upsertMessages("account-1", "INBOX", listOf(message))

        val account = manager.account("account-1")
        assertEquals(listOf(mailbox), account.observeMailboxes().first())
        assertEquals(listOf(message), account.observeMessages("INBOX").first())
    }

    @Test
    fun accountControllerRejectsCrossAccountMessageIdsBeforeConnecting() = runTest {
        val repository = FakeAccountRepository()
        val credentialProvider = RecordingCredentialProvider()
        val manager = MailManager(repository, FakeStateStore(), credentialProvider)
        manager.upsertAccount(imapProfile("account-1"))

        val account = manager.account("account-1")
        val error = try {
            account.markRead(
                listOf(UnifiedMessageId("account-2", "INBOX", "42", MailProtocol.IMAP)),
                read = true
            )
            fail("Expected cross-account message ID to be rejected")
            throw AssertionError("unreachable")
        } catch (error: MailManagerException) {
            error
        }

        assertEquals(MailErrorCode.INVALID_REQUEST, error.code)
        assertTrue(error.message.contains("account-2"))
        assertEquals(emptyList<String>(), credentialProvider.requests)
    }

    @Test
    fun nativeClientExposureIsExplicitOptIn() {
        val defaultManager = MailManager(FakeAccountRepository(), FakeStateStore(), FakeCredentialProvider())
        val optInManager = MailManager(
            FakeAccountRepository(),
            FakeStateStore(),
            FakeCredentialProvider(),
            exposeNativeClients = true
        )

        assertNull(defaultManager.account("account-1").imapClientOrNull())
        assertNull(defaultManager.account("account-1").jmapClientOrNull())
        assertNull(optInManager.account("account-1").imapClientOrNull())
        assertNull(optInManager.account("account-1").jmapClientOrNull())
    }

    @Test
    fun imapMailboxMapperUsesMailboxNameAsUnifiedId() {
        val mailbox = Mailbox(
            name = "Archive",
            raw = "Archive",
            delimiter = "/",
            attributes = listOf("\\Archive"),
            specialUse = SpecialUse.ARCHIVE
        )

        val unified = mailbox.toUnifiedMailbox()

        assertEquals("Archive", unified.id)
        assertEquals(MailProtocol.IMAP, unified.protocol)
        assertEquals(UnifiedMailboxRole.ARCHIVE, unified.role)
        assertEquals("/", unified.delimiter)
        assertEquals(listOf("\\Archive"), unified.attributes)
    }

    @Test
    fun imapMessageMapperUsesUidAndMailboxForUnifiedId() {
        val crypto = MessageCryptoStatus(
            protocol = CryptoProtocol.OPENPGP,
            signed = true,
            encrypted = true,
            signatureStatus = CryptoSignatureStatus.UNKNOWN_KEY
        )
        val summary = MessageSummary(
            seq = 7,
            uid = 42,
            flags = listOf("\\Seen"),
            seen = true,
            subject = "Subject",
            from = "Sender <sender@example.com>",
            date = "Mon, 01 Jan 2024 10:00:00 +0000",
            preview = "Preview",
            attachmentCount = 2,
            crypto = crypto
        )

        val unified = summary.toUnifiedMessageSummary("account-1", "INBOX")

        assertEquals(UnifiedMessageId("account-1", "INBOX", "42", MailProtocol.IMAP), unified.id)
        assertEquals("Subject", unified.subject)
        assertEquals(UnifiedEmailAddress("Sender", "sender@example.com"), unified.from.single())
        assertTrue(unified.read)
        assertTrue(unified.hasAttachments)
        assertEquals(2, unified.attachmentCount)
        assertEquals(crypto, unified.crypto)
    }

    @Test
    fun imapBodyMapperPreservesCryptoStatus() {
        val crypto = MessageCryptoStatus(
            protocol = CryptoProtocol.SMIME,
            signed = true,
            encrypted = false,
            signatureStatus = CryptoSignatureStatus.VALID,
            signerIds = listOf("alice@example.com")
        )
        val body = MessageBody(
            uid = 42,
            subject = "Subject",
            from = "Alice <alice@example.com>",
            to = listOf("Bob <bob@example.com>"),
            date = "Mon, 01 Jan 2024 10:00:00 +0000",
            text = "Body",
            html = null,
            attachments = emptyList(),
            crypto = crypto,
            raw = ""
        )

        val unified = body.toUnifiedMessageBody("account-1", "INBOX")

        assertEquals(crypto, unified.crypto)
    }

    @Test
    fun unifiedSendRequestPassesCryptoToNativeSendRequest() {
        val crypto = OutboundCrypto(
            protocol = CryptoProtocol.OPENPGP,
            mode = OutboundCryptoMode.SIGN,
            signer = CryptoSigner(
                privateMaterial = CryptoKeyMaterial(
                    format = CryptoKeyFormat.ARMORED,
                    value = "private-key"
                )
            )
        )

        val request = UnifiedSendRequest(
            to = listOf("recipient@example.com"),
            subject = "Subject",
            text = "Body",
            crypto = crypto
        ).toSendRequest()

        assertEquals(crypto, request.crypto)
    }

    @Test
    fun jmapMailboxMapperPreservesJmapIdAndCounts() {
        val mailbox = JmapMailbox(
            id = "mbx-1",
            name = "Inbox",
            parentId = null,
            role = "inbox",
            sortOrder = 10,
            totalEmails = 12,
            unreadEmails = 3,
            totalThreads = 10,
            unreadThreads = 2,
            isSubscribed = true,
            rights = null
        )

        val unified = mailbox.toUnifiedMailbox()

        assertEquals("mbx-1", unified.id)
        assertEquals(MailProtocol.JMAP, unified.protocol)
        assertEquals(UnifiedMailboxRole.INBOX, unified.role)
        assertEquals(12, unified.totalMessages)
        assertEquals(3, unified.unreadMessages)
        assertEquals(true, unified.isSubscribed)
    }

    @Test
    fun jmapEmailMapperRoutesByJmapProtocolAndKeywords() {
        val email = JmapEmail(
            id = "email-1",
            blobId = null,
            threadId = "thread-1",
            mailboxIds = listOf("mbx-1"),
            keywords = listOf("\$seen", "\$flagged"),
            size = 4096,
            receivedAt = 1_700_000_000_000,
            sentAt = null,
            messageId = listOf("message-id"),
            inReplyTo = emptyList(),
            references = emptyList(),
            from = listOf(JmapEmailAddress("Sender", "sender@example.com")),
            to = listOf(JmapEmailAddress(null, "to@example.com")),
            cc = emptyList(),
            bcc = emptyList(),
            replyTo = emptyList(),
            subject = "JMAP subject",
            preview = "JMAP preview",
            hasAttachment = false,
            textBody = emptyList(),
            htmlBody = emptyList(),
            attachments = emptyList()
        )

        val unified = email.toUnifiedMessageSummary("account-1")

        assertEquals(UnifiedMessageId("account-1", "mbx-1", "email-1", MailProtocol.JMAP), unified.id)
        assertEquals("thread-1", unified.threadId)
        assertTrue(unified.read)
        assertTrue(unified.flagged)
        assertFalse(unified.hasAttachments)
        assertEquals(UnifiedEmailAddress("Sender", "sender@example.com"), unified.from.single())
    }

    @Test
    fun mailManagerExceptionPreservesMailErrorCodeAndMessage() {
        val error = MailError(MailErrorCode.AUTH, "bad credentials")

        val managerError = MailManagerException.from(error)

        assertEquals(MailErrorCode.AUTH, managerError.code)
        assertEquals("bad credentials", managerError.message)
        assertEquals(error, managerError.cause)
    }

    private fun imapProfile(accountId: String): MailAccountProfile =
        MailAccountProfile(
            id = accountId,
            email = "$accountId@example.com",
            protocol = MailProtocolConfig.ImapSmtp(
                username = accountId,
                imap = ServerConfig("imap.example.com", 993),
                smtp = ServerConfig("smtp.example.com", 465)
            )
        )
}

private class FakeAccountRepository : MailAccountRepository {
    private val accounts = MutableStateFlow<List<MailAccountProfile>>(emptyList())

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

private class FakeStateStore : MailStateStore {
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
        messageFlows.getOrPut(accountId to mailboxId) { MutableStateFlow(emptyList()) }.value = messages
    }

    override suspend fun saveSyncState(accountId: String, mailboxId: String, state: UnifiedSyncState) {
        syncStates[accountId to mailboxId] = state
    }

    override suspend fun getSyncState(accountId: String, mailboxId: String): UnifiedSyncState? =
        syncStates[accountId to mailboxId]
}

private class FakeCredentialProvider : MailCredentialProvider {
    override suspend fun credentialFor(accountId: String): Credential =
        Credential.Password("secret")

    override suspend fun refreshOAuthToken(accountId: String): String? = null
}

private class RecordingCredentialProvider : MailCredentialProvider {
    val requests = mutableListOf<String>()

    override suspend fun credentialFor(accountId: String): Credential {
        requests += accountId
        return Credential.Password("secret")
    }

    override suspend fun refreshOAuthToken(accountId: String): String? = null
}
