package dev.mailjni.e2e

import dev.mailjni.BodyOptions
import dev.mailjni.FetchQuery
import dev.mailjni.MailClient
import dev.mailjni.Mailbox
import dev.mailjni.SearchRequest
import dev.mailjni.SendRequest
import dev.mailjni.SortRequest
import dev.mailjni.SpecialUse
import dev.mailjni.SyncRequest
import dev.mailjni.ThreadRequest
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID

class LiveMailClientE2ETest {
    @Test
    fun liveImapAndSmtpExerciseCoreClientFunctionality() = runBlocking {
        val live = LiveMailEnvironment.fromEnvironment()
        withTimeout(180_000) {
            MailClient.init(live.runtimeConfig)
            MailClient.checkSmtpConnection(live.accountConfig)
            val client = MailClient.open(live.accountConfig)
            try {
                val mailboxes = client.listMailboxes()
                assertFalse("Expected at least one mailbox", mailboxes.isEmpty())
                val inbox = mailboxes.firstSpecial(SpecialUse.INBOX) ?: mailboxes.firstByName("INBOX")
                assertNotNull("Expected an Inbox mailbox", inbox)

                client.listSubscribedMailboxes()
                client.discoverSpecialFolders()
                val capabilities = client.capabilities(refresh = true)
                if (capabilities.namespace) {
                    assertTrue(client.namespace().personal.isNotEmpty())
                }

                mailboxes.forEach { mailbox ->
                    val stats = client.mailboxStats(mailbox.name)
                    assertEquals(mailbox.name, stats.mailbox)
                    client.syncMailbox(SyncRequest(mailbox = mailbox.name))
                    val summaries = client.fetchMessages(
                        FetchQuery(mailbox = mailbox.name, uidSet = "1:*", limit = 5)
                    )
                    summaries.firstOrNull { it.uid != null }?.let { summary ->
                        val body = client.fetchMessageBody(
                            summary.uid!!.toLong(),
                            BodyOptions(mailbox = mailbox.name, includeRaw = true)
                        )
                        assertEquals(summary.uid, body.uid)
                        assertFalse(body.raw.isBlank())
                    }
                }

                val inboxName = inbox!!.name
                val inboxSummaries = client.fetchMessages(FetchQuery(mailbox = inboxName, uidSet = "1:*", limit = 10))
                assertFalse("Inbox should contain readable messages for live E2E", inboxSummaries.isEmpty())
                client.search(SearchRequest(mailbox = inboxName))
                if (capabilities.sort) {
                    client.sortedSearch(SortRequest(search = SearchRequest(mailbox = inboxName)))
                }
                if (capabilities.thread) {
                    client.thread(ThreadRequest(search = SearchRequest(mailbox = inboxName)))
                }
                runCatching { client.mailboxQuota(inboxName) }

                exerciseMailboxLifecycle(client)
                exerciseDraftLifecycle(client, live, mailboxes)
                exerciseRealSmtpSendAndImapReadback(client, live, inboxName)
            } finally {
                client.close()
            }
        }
    }

    private suspend fun exerciseMailboxLifecycle(client: MailClient) {
        val base = "MailJniE2E-${UUID.randomUUID()}"
        val renamed = "$base-Renamed"
        val created = runCatching { client.createMailbox(base) }
        if (created.isFailure) {
            return
        }
        try {
            assertTrue(client.listMailboxes().any { it.name == base })
            client.subscribeMailbox(base, subscribed = true)
            assertTrue(client.listSubscribedMailboxes().any { it.name == base })
            client.renameMailbox(base, renamed)
            assertTrue(client.listMailboxes().any { it.name == renamed })
            client.subscribeMailbox(renamed, subscribed = false)
        } finally {
            runCatching { client.deleteMailbox(renamed) }
            runCatching { client.deleteMailbox(base) }
        }
    }

    private suspend fun exerciseDraftLifecycle(
        client: MailClient,
        live: LiveMailEnvironment,
        mailboxes: List<Mailbox>
    ) {
        val drafts = mailboxes.firstSpecial(SpecialUse.DRAFTS) ?: return
        val subject = live.uniqueSubject("Mail JNI Kotlin E2E draft")
        client.saveDraft(
            SendRequest(
                from = live.email,
                to = listOf(live.email),
                subject = subject,
                text = "Draft created by Kotlin E2E test."
            )
        ).also { result ->
            assertTrue(result.appended)
            assertFalse(result.mailbox.isBlank())
        }

        val found = pollSearch(client, drafts.name, subject)
        assertFalse("Saved draft should be searchable in Drafts", found.isEmpty())
        cleanupCreatedMessages(client, drafts.name, found)
    }

    private suspend fun exerciseRealSmtpSendAndImapReadback(
        client: MailClient,
        live: LiveMailEnvironment,
        inboxName: String
    ) {
        val subject = live.uniqueSubject("Mail JNI Kotlin E2E SMTP")
        val text = "Message created by Kotlin E2E test to verify SMTP send and IMAP readback."
        val send = client.send(
            SendRequest(
                from = live.email,
                to = listOf(live.email),
                subject = subject,
                text = text
            )
        )
        assertTrue(send.response, send.accepted)

        val found = pollSearch(client, inboxName, subject)
        assertFalse("Sent test message should arrive in Inbox", found.isEmpty())
        val body = client.fetchMessageBody(found.first().toLong(), BodyOptions(mailbox = inboxName))
        assertEquals(found.first(), body.uid)
        assertTrue(body.subject.orEmpty().contains(subject))
        assertTrue((body.text.orEmpty() + body.html.orEmpty()).contains("Kotlin E2E"))
        cleanupCreatedMessages(client, inboxName, found)
    }

    private suspend fun pollSearch(
        client: MailClient,
        mailbox: String,
        subject: String,
        attempts: Int = 12
    ): List<Int> {
        repeat(attempts) {
            val found = client.search(SearchRequest(mailbox = mailbox, subject = subject))
            if (found.isNotEmpty()) {
                return found.map { it.toInt() }
            }
            delay(2_500)
        }
        return emptyList()
    }

    private suspend fun cleanupCreatedMessages(client: MailClient, mailbox: String, uids: List<Int>) {
        if (uids.isEmpty()) return
        val uidSet = uids.joinToString(",")
        runCatching { client.delete(uidSet, expunge = true, mailbox = mailbox) }
    }

    private fun List<Mailbox>.firstSpecial(use: SpecialUse): Mailbox? =
        firstOrNull { it.specialUse == use }

    private fun List<Mailbox>.firstByName(name: String): Mailbox? =
        firstOrNull { it.name.equals(name, ignoreCase = true) }
}
