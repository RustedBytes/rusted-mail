package dev.mailjni

import kotlin.coroutines.Continuation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive

class JmapClient private constructor(private val sessionId: Long) {
    suspend fun sessionInfo(): JmapSessionInfo =
        call(MailNative::jmapSessionInfo, MailJson::jmapSessionInfo)

    suspend fun refreshSession(): JmapSessionInfo =
        call(MailNative::jmapRefreshSession, MailJson::jmapSessionInfo)

    suspend fun listMailboxes(request: JmapMailboxQueryRequest = JmapMailboxQueryRequest()): List<JmapMailbox> =
        call(
            start = { continuation ->
                MailNative.jmapListMailboxes(sessionId, MailJson.jmapMailboxQueryRequest(request), continuation)
            },
            parse = MailJson::jmapMailboxes
        )

    suspend fun getMailbox(mailboxId: String): JmapMailbox =
        call(
            start = { continuation -> MailNative.jmapGetMailbox(sessionId, mailboxId, continuation) },
            parse = MailJson::jmapMailbox
        )

    suspend fun createMailbox(request: JmapMailboxCreateRequest): JmapMailbox =
        call(
            start = { continuation ->
                MailNative.jmapCreateMailbox(sessionId, MailJson.jmapMailboxCreateRequest(request), continuation)
            },
            parse = MailJson::jmapMailbox
        )

    suspend fun renameMailbox(mailboxId: String, name: String): JmapMailbox? =
        call(
            start = { continuation -> MailNative.jmapRenameMailbox(sessionId, mailboxId, name, continuation) },
            parse = MailJson::jmapMailboxOrNull
        )

    suspend fun deleteMailbox(mailboxId: String, deleteEmails: Boolean = false) {
        call(
            start = { continuation -> MailNative.jmapDeleteMailbox(sessionId, mailboxId, deleteEmails, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun queryEmails(request: JmapEmailQueryRequest = JmapEmailQueryRequest()): JmapQueryResult =
        call(
            start = { continuation ->
                MailNative.jmapQueryEmails(sessionId, MailJson.jmapEmailQueryRequest(request), continuation)
            },
            parse = MailJson::jmapQueryResult
        )

    suspend fun getEmail(emailId: String): JmapEmail =
        call(
            start = { continuation -> MailNative.jmapGetEmail(sessionId, emailId, continuation) },
            parse = MailJson::jmapEmail
        )

    suspend fun importEmail(request: JmapEmailImportRequest): JmapEmail =
        call(
            start = { continuation ->
                MailNative.jmapImportEmail(sessionId, MailJson.jmapEmailImportRequest(request), continuation)
            },
            parse = MailJson::jmapEmail
        )

    suspend fun setEmailKeyword(emailId: String, keyword: String, enabled: Boolean): JmapEmail? =
        call(
            start = { continuation ->
                MailNative.jmapSetEmailKeyword(sessionId, emailId, keyword, enabled, continuation)
            },
            parse = MailJson::jmapEmailOrNull
        )

    suspend fun setEmailKeywords(emailId: String, keywords: List<String>): JmapEmail? =
        call(
            start = { continuation ->
                MailNative.jmapSetEmailKeywords(
                    sessionId,
                    emailId,
                    MailJson.jmapEmailSetKeywordsRequest(JmapEmailSetKeywordsRequest(keywords)),
                    continuation
                )
            },
            parse = MailJson::jmapEmailOrNull
        )

    suspend fun setEmailMailboxes(emailId: String, mailboxIds: List<String>): JmapEmail? =
        call(
            start = { continuation ->
                MailNative.jmapSetEmailMailboxes(
                    sessionId,
                    emailId,
                    MailJson.jmapEmailSetMailboxesRequest(JmapEmailSetMailboxesRequest(mailboxIds)),
                    continuation
                )
            },
            parse = MailJson::jmapEmailOrNull
        )

    suspend fun destroyEmail(emailId: String) {
        call(
            start = { continuation -> MailNative.jmapDestroyEmail(sessionId, emailId, continuation) },
            parse = MailJson::unit
        )
    }

    suspend fun close() {
        call(MailNative::jmapCloseSession, MailJson::unit)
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
        suspend fun open(config: JmapConfig): JmapClient {
            val session = nativeCall(
                start = { continuation -> MailNative.jmapOpenSession(MailJson.jmapConfig(config), continuation) },
                parse = MailJson::jmapOpenSession
            )
            return JmapClient(session.sessionId)
        }
    }
}
