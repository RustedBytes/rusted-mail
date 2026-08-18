package dev.mailjni.manager

import dev.mailjni.HeaderEntry
import dev.mailjni.MailError
import dev.mailjni.MailErrorCode
import dev.mailjni.MessageHeader
import dev.mailjni.MessageCryptoStatus
import dev.mailjni.MessagePriority
import dev.mailjni.OutboundCrypto
import dev.mailjni.ProviderPreset
import dev.mailjni.SendAttachment
import dev.mailjni.ServerConfig

enum class MailProtocol {
    IMAP,
    JMAP
}

data class MailAccountProfile(
    val id: String,
    val email: String,
    val displayName: String? = null,
    val protocol: MailProtocolConfig,
    val localStorePath: String? = null
)

sealed interface MailProtocolConfig {
    data class ImapSmtp(
        val username: String,
        val imap: ServerConfig,
        val smtp: ServerConfig? = null
    ) : MailProtocolConfig

    data class Jmap(
        val url: String,
        val username: String? = null,
        val trustedHosts: List<String> = emptyList(),
        val defaultAccountId: String? = null
    ) : MailProtocolConfig
}

sealed interface AccountConnectionState {
    object Disconnected : AccountConnectionState
    object Connecting : AccountConnectionState

    data class Connected(
        val accountId: String,
        val protocol: MailProtocol
    ) : AccountConnectionState

    data class Failed(
        val accountId: String,
        val error: MailManagerException
    ) : AccountConnectionState
}

enum class SyncMode {
    Full,
    Incremental
}

enum class UnifiedMailboxRole {
    INBOX,
    SENT,
    DRAFTS,
    TRASH,
    ARCHIVE,
    JUNK,
    IMPORTANT,
    OTHER
}

enum class UnifiedFlag(
    val imapName: String,
    val jmapKeyword: String
) {
    SEEN("\\Seen", "\$seen"),
    ANSWERED("\\Answered", "\$answered"),
    FLAGGED("\\Flagged", "\$flagged"),
    DELETED("\\Deleted", "\$deleted"),
    DRAFT("\\Draft", "\$draft"),
    IMPORTANT("\$Important", "\$important")
}

data class UnifiedMailbox(
    val id: String,
    val name: String,
    val protocol: MailProtocol,
    val parentId: String? = null,
    val role: UnifiedMailboxRole? = null,
    val rawPath: String? = null,
    val delimiter: String? = null,
    val attributes: List<String> = emptyList(),
    val totalMessages: Int? = null,
    val unreadMessages: Int? = null,
    val isSubscribed: Boolean? = null,
    val sortOrder: Int? = null
)

data class UnifiedMessageId(
    val accountId: String,
    val mailboxId: String,
    val raw: String,
    val protocol: MailProtocol
)

data class UnifiedEmailAddress(
    val name: String? = null,
    val email: String
) {
    override fun toString(): String = if (name.isNullOrBlank()) email else "$name <$email>"
}

data class UnifiedAttachment(
    val id: String? = null,
    val filename: String? = null,
    val contentType: String? = null,
    val contentId: String? = null,
    val size: Int? = null,
    val inline: Boolean = false
)

data class UnifiedAttachmentChunk(
    val attachment: UnifiedAttachment,
    val offset: Int,
    val length: Int,
    val eof: Boolean,
    val base64: String
)

data class UnifiedMessageSummary(
    val id: UnifiedMessageId,
    val mailboxIds: List<String> = listOf(id.mailboxId),
    val threadId: String? = null,
    val subject: String? = null,
    val from: List<UnifiedEmailAddress> = emptyList(),
    val to: List<UnifiedEmailAddress> = emptyList(),
    val cc: List<UnifiedEmailAddress> = emptyList(),
    val replyTo: List<UnifiedEmailAddress> = emptyList(),
    val date: String? = null,
    val timestampMs: Long? = null,
    val preview: String? = null,
    val flags: List<String> = emptyList(),
    val read: Boolean = false,
    val answered: Boolean = false,
    val flagged: Boolean = false,
    val deleted: Boolean = false,
    val draft: Boolean = false,
    val size: Int? = null,
    val hasAttachments: Boolean = false,
    val attachmentCount: Int = 0,
    val messageId: String? = null,
    val crypto: MessageCryptoStatus = MessageCryptoStatus()
)

data class UnifiedMessageBody(
    val id: UnifiedMessageId,
    val mailboxIds: List<String> = listOf(id.mailboxId),
    val threadId: String? = null,
    val subject: String? = null,
    val from: List<UnifiedEmailAddress> = emptyList(),
    val to: List<UnifiedEmailAddress> = emptyList(),
    val cc: List<UnifiedEmailAddress> = emptyList(),
    val bcc: List<UnifiedEmailAddress> = emptyList(),
    val replyTo: List<UnifiedEmailAddress> = emptyList(),
    val date: String? = null,
    val timestampMs: Long? = null,
    val preview: String? = null,
    val text: String? = null,
    val html: String? = null,
    val textParts: List<String> = emptyList(),
    val htmlParts: List<String> = emptyList(),
    val raw: String? = null,
    val attachments: List<UnifiedAttachment> = emptyList(),
    val headers: List<MessageHeader> = emptyList(),
    val messageId: String? = null,
    val inReplyTo: List<String> = emptyList(),
    val references: List<String> = emptyList(),
    val flags: List<String> = emptyList(),
    val read: Boolean = false,
    val answered: Boolean = false,
    val flagged: Boolean = false,
    val deleted: Boolean = false,
    val draft: Boolean = false,
    val size: Int? = null,
    val crypto: MessageCryptoStatus = MessageCryptoStatus()
)

data class UnifiedSearchRequest(
    val mailboxId: String? = null,
    val query: String = "",
    val from: String? = null,
    val to: String? = null,
    val subject: String? = null,
    val body: String? = null,
    val text: String? = null,
    val seen: Boolean? = null,
    val flagged: Boolean? = null,
    val deleted: Boolean? = null,
    val answered: Boolean? = null,
    val hasAttachment: Boolean? = null,
    val since: String? = null,
    val before: String? = null,
    val afterTimestampMs: Long? = null,
    val beforeTimestampMs: Long? = null,
    val larger: Int? = null,
    val smaller: Int? = null,
    val limit: Int = 50
)

data class UnifiedSendRequest(
    val from: String? = null,
    val to: List<String>,
    val cc: List<String> = emptyList(),
    val bcc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val subject: String,
    val text: String? = null,
    val html: String? = null,
    val messageId: String? = null,
    val inReplyTo: String? = null,
    val references: List<String> = emptyList(),
    val priority: MessagePriority? = null,
    val headers: List<HeaderEntry> = emptyList(),
    val attachments: List<SendAttachment> = emptyList(),
    val crypto: OutboundCrypto? = null
) {
    fun toSendRequest(): dev.mailjni.SendRequest = dev.mailjni.SendRequest(
        from = from,
        to = to,
        cc = cc,
        bcc = bcc,
        replyTo = replyTo,
        subject = subject,
        text = text,
        html = html,
        messageId = messageId,
        inReplyTo = inReplyTo,
        references = references,
        priority = priority,
        headers = headers,
        attachments = attachments,
        crypto = crypto
    )
}

data class UnifiedSendResult(
    val accountId: String,
    val protocol: MailProtocol,
    val accepted: Boolean,
    val response: String
)

data class UnifiedDraftResult(
    val accountId: String,
    val protocol: MailProtocol,
    val mailboxId: String?,
    val appended: Boolean,
    val response: String
)

data class UnifiedSyncState(
    val accountId: String,
    val mailboxId: String,
    val protocol: MailProtocol,
    val uidValidity: Long? = null,
    val uidNext: Long? = null,
    val highestModSeq: Long? = null,
    val knownUidSet: String = "",
    val jmapState: String? = null,
    val totalMessages: Int? = null,
    val updatedAtMs: Long = System.currentTimeMillis()
)

class MailManagerException(
    val code: MailErrorCode,
    override val message: String,
    cause: Throwable? = null
) : RuntimeException(message, cause) {
    companion object {
        fun from(error: Throwable): MailManagerException = when (error) {
            is MailManagerException -> error
            is MailError -> MailManagerException(error.code, error.message, error)
            else -> MailManagerException(
                MailErrorCode.INTERNAL,
                error.message ?: "Unexpected mail manager error",
                error
            )
        }

        fun invalidRequest(message: String): MailManagerException =
            MailManagerException(MailErrorCode.INVALID_REQUEST, message)

        fun notFound(message: String): MailManagerException =
            MailManagerException(MailErrorCode.NOT_FOUND, message)
    }
}

typealias MailProviderPreset = ProviderPreset
