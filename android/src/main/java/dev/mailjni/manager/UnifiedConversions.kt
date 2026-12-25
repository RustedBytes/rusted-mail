package dev.mailjni.manager

import dev.mailjni.AccountConfig
import dev.mailjni.AttachmentChunk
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

fun Mailbox.toUnifiedMailbox(): UnifiedMailbox = UnifiedMailbox(
    id = name,
    name = name,
    protocol = MailProtocol.IMAP,
    role = specialUse?.toUnifiedMailboxRole(),
    rawPath = raw,
    delimiter = delimiter,
    attributes = attributes
)

fun JmapMailbox.toUnifiedMailbox(): UnifiedMailbox = UnifiedMailbox(
    id = id,
    name = name ?: id,
    protocol = MailProtocol.JMAP,
    parentId = parentId,
    role = role.toUnifiedMailboxRole(),
    totalMessages = totalEmails,
    unreadMessages = unreadEmails,
    isSubscribed = isSubscribed,
    sortOrder = sortOrder
)

fun MessageSummary.toUnifiedMessageSummary(
    accountId: String,
    mailboxId: String
): UnifiedMessageSummary {
    val rawId = uid?.toString() ?: seq.toString()
    return UnifiedMessageSummary(
        id = UnifiedMessageId(accountId, mailboxId, rawId, MailProtocol.IMAP),
        subject = subject,
        from = from?.let { listOf(it.toUnifiedEmailAddress()) }.orEmpty(),
        to = to.map { it.toUnifiedEmailAddress() },
        cc = cc.map { it.toUnifiedEmailAddress() },
        replyTo = replyTo.map { it.toUnifiedEmailAddress() },
        date = date ?: internalDate,
        preview = preview,
        flags = flags,
        read = seen,
        answered = answered,
        flagged = flagged,
        deleted = deleted,
        draft = draft,
        size = size,
        hasAttachments = attachmentCount > 0,
        attachmentCount = attachmentCount,
        messageId = messageId,
        crypto = crypto
    )
}

fun MessageBody.toUnifiedMessageBody(
    accountId: String,
    mailboxId: String
): UnifiedMessageBody = UnifiedMessageBody(
    id = UnifiedMessageId(accountId, mailboxId, uid.toString(), MailProtocol.IMAP),
    subject = subject,
    from = from?.let { listOf(it.toUnifiedEmailAddress()) }.orEmpty(),
    to = to.map { it.toUnifiedEmailAddress() },
    cc = cc.map { it.toUnifiedEmailAddress() },
    replyTo = replyTo.map { it.toUnifiedEmailAddress() },
    date = date,
    text = text,
    html = html,
    textParts = textParts,
    htmlParts = htmlParts,
    raw = raw,
    attachments = attachments.map {
        UnifiedAttachment(
            id = it.index.toString(),
            filename = it.filename,
            contentType = it.contentType,
            contentId = it.contentId,
            size = it.size,
            inline = it.inline
        )
    },
    headers = headers,
    messageId = messageId,
    inReplyTo = inReplyTo,
    references = references,
    crypto = crypto
)

fun AttachmentChunk.toUnifiedAttachmentChunk(): UnifiedAttachmentChunk =
    UnifiedAttachmentChunk(
        attachment = UnifiedAttachment(
            id = index.toString(),
            filename = filename,
            contentType = contentType,
            contentId = contentId,
            size = size,
            inline = inline
        ),
        offset = offset,
        length = length,
        eof = eof,
        base64 = base64
    )

fun JmapEmail.toUnifiedMessageSummary(
    accountId: String,
    fallbackMailboxId: String = ""
): UnifiedMessageSummary {
    val primaryMailboxId = mailboxIds.firstOrNull() ?: fallbackMailboxId
    return UnifiedMessageSummary(
        id = UnifiedMessageId(accountId, primaryMailboxId, id, MailProtocol.JMAP),
        mailboxIds = mailboxIds.ifEmpty { listOf(primaryMailboxId) },
        threadId = threadId,
        subject = subject,
        from = from.map { it.toUnifiedEmailAddress() },
        to = to.map { it.toUnifiedEmailAddress() },
        cc = cc.map { it.toUnifiedEmailAddress() },
        replyTo = replyTo.map { it.toUnifiedEmailAddress() },
        timestampMs = (receivedAt ?: sentAt)?.let { it * 1000L },
        preview = preview,
        flags = keywords,
        read = keywords.contains(UnifiedFlag.SEEN.jmapKeyword),
        answered = keywords.contains(UnifiedFlag.ANSWERED.jmapKeyword),
        flagged = keywords.contains(UnifiedFlag.FLAGGED.jmapKeyword),
        deleted = keywords.contains(UnifiedFlag.DELETED.jmapKeyword),
        draft = keywords.contains(UnifiedFlag.DRAFT.jmapKeyword),
        size = size,
        hasAttachments = hasAttachment,
        attachmentCount = attachments.size,
        messageId = messageId.firstOrNull()
    )
}

fun JmapEmail.toUnifiedMessageBody(
    accountId: String,
    fallbackMailboxId: String = ""
): UnifiedMessageBody {
    val primaryMailboxId = mailboxIds.firstOrNull() ?: fallbackMailboxId
    return UnifiedMessageBody(
        id = UnifiedMessageId(accountId, primaryMailboxId, id, MailProtocol.JMAP),
        mailboxIds = mailboxIds.ifEmpty { listOf(primaryMailboxId) },
        threadId = threadId,
        subject = subject,
        from = from.map { it.toUnifiedEmailAddress() },
        to = to.map { it.toUnifiedEmailAddress() },
        cc = cc.map { it.toUnifiedEmailAddress() },
        bcc = bcc.map { it.toUnifiedEmailAddress() },
        replyTo = replyTo.map { it.toUnifiedEmailAddress() },
        timestampMs = (receivedAt ?: sentAt)?.let { it * 1000L },
        preview = preview,
        attachments = attachments.map {
            UnifiedAttachment(
                id = it.partId ?: it.blobId,
                filename = it.name,
                contentType = it.contentType,
                contentId = it.contentId,
                size = it.size,
                inline = it.disposition.equals("inline", ignoreCase = true)
            )
        },
        messageId = messageId.firstOrNull(),
        inReplyTo = inReplyTo,
        references = references,
        flags = keywords,
        read = keywords.contains(UnifiedFlag.SEEN.jmapKeyword),
        answered = keywords.contains(UnifiedFlag.ANSWERED.jmapKeyword),
        flagged = keywords.contains(UnifiedFlag.FLAGGED.jmapKeyword),
        deleted = keywords.contains(UnifiedFlag.DELETED.jmapKeyword),
        draft = keywords.contains(UnifiedFlag.DRAFT.jmapKeyword),
        size = size
    )
}

fun JmapEmailAddress.toUnifiedEmailAddress(): UnifiedEmailAddress =
    UnifiedEmailAddress(name = name, email = email)

fun String.toUnifiedEmailAddress(): UnifiedEmailAddress {
    val match = ADDRESS_WITH_NAME.matchEntire(this.trim())
    if (match != null) {
        val name = match.groupValues[1].trim().trim('"').ifBlank { null }
        return UnifiedEmailAddress(name = name, email = match.groupValues[2].trim())
    }
    return UnifiedEmailAddress(email = trim())
}

private fun SpecialUse.toUnifiedMailboxRole(): UnifiedMailboxRole = when (this) {
    SpecialUse.INBOX -> UnifiedMailboxRole.INBOX
    SpecialUse.SENT -> UnifiedMailboxRole.SENT
    SpecialUse.DRAFTS -> UnifiedMailboxRole.DRAFTS
    SpecialUse.TRASH -> UnifiedMailboxRole.TRASH
    SpecialUse.ARCHIVE -> UnifiedMailboxRole.ARCHIVE
    SpecialUse.JUNK -> UnifiedMailboxRole.JUNK
}

private fun String?.toUnifiedMailboxRole(): UnifiedMailboxRole? = when (this?.lowercase()) {
    "inbox" -> UnifiedMailboxRole.INBOX
    "sent" -> UnifiedMailboxRole.SENT
    "drafts" -> UnifiedMailboxRole.DRAFTS
    "trash" -> UnifiedMailboxRole.TRASH
    "archive" -> UnifiedMailboxRole.ARCHIVE
    "junk" -> UnifiedMailboxRole.JUNK
    "important" -> UnifiedMailboxRole.IMPORTANT
    null, "", "none" -> null
    else -> UnifiedMailboxRole.OTHER
}

private val ADDRESS_WITH_NAME = Regex("""^\s*(.*?)\s*<([^>]+)>\s*$""")
