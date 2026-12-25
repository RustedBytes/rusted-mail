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

internal fun UnifiedSearchRequest.toImapSearchRequest(mailboxId: String): SearchRequest =
    SearchRequest(
        mailbox = mailboxId,
        query = query,
        from = from,
        to = to,
        subject = subject,
        body = body,
        text = text,
        seen = seen,
        flagged = flagged,
        deleted = deleted,
        answered = answered,
        since = since,
        before = before,
        larger = larger,
        smaller = smaller
    )

internal fun UnifiedSearchRequest.toJmapEmailQueryRequest(): JmapEmailQueryRequest =
    JmapEmailQueryRequest(
        inMailbox = mailboxId,
        text = text ?: query.ifBlank { null },
        from = from,
        to = to,
        subject = subject,
        body = body,
        hasKeyword = when {
            seen == true -> UnifiedFlag.SEEN.jmapKeyword
            flagged == true -> UnifiedFlag.FLAGGED.jmapKeyword
            answered == true -> UnifiedFlag.ANSWERED.jmapKeyword
            deleted == true -> UnifiedFlag.DELETED.jmapKeyword
            else -> null
        },
        notKeyword = when {
            seen == false -> UnifiedFlag.SEEN.jmapKeyword
            flagged == false -> UnifiedFlag.FLAGGED.jmapKeyword
            answered == false -> UnifiedFlag.ANSWERED.jmapKeyword
            deleted == false -> UnifiedFlag.DELETED.jmapKeyword
            else -> null
        },
        hasAttachment = hasAttachment,
        // JMAP requests take whole seconds; round outwards so no match is lost.
        after = afterTimestampMs?.let { Math.floorDiv(it, 1000L) },
        before = beforeTimestampMs?.let { Math.floorDiv(it + 999L, 1000L) },
        minSize = larger,
        maxSize = smaller,
        sort = listOf(JmapEmailSort.RECEIVED_AT)
    )
