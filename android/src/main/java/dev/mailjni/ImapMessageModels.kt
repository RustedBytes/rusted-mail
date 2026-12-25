package dev.mailjni

data class Mailbox(
    val name: String,
    val raw: String,
    val delimiter: String?,
    val attributes: List<String>,
    val specialUse: SpecialUse?
)

enum class SpecialUse {
    INBOX,
    SENT,
    DRAFTS,
    TRASH,
    ARCHIVE,
    JUNK
}

data class SpecialFolders(
    val inbox: String?,
    val sent: String?,
    val drafts: String?,
    val trash: String?,
    val archive: String?,
    val junk: String?
)

data class ImapCapabilities(
    val imap4rev1: Boolean,
    val imap4rev2: Boolean,
    val starttls: Boolean,
    val loginDisabled: Boolean,
    val idle: Boolean,
    val namespace: Boolean,
    val quota: Boolean,
    val sort: Boolean,
    val thread: Boolean,
    val unselect: Boolean,
    val condstore: Boolean,
    val qresync: Boolean,
    val moveExt: Boolean,
    val uidplus: Boolean,
    val literalPlus: Boolean,
    val literalMinus: Boolean,
    val enable: Boolean,
    val compressDeflate: Boolean,
    val authPlain: Boolean,
    val authLogin: Boolean,
    val authXoauth2: Boolean,
    val authOauthbearer: Boolean
)

data class ImapNamespace(
    val personal: List<NamespaceEntry>,
    val otherUsers: List<NamespaceEntry>,
    val shared: List<NamespaceEntry>,
    val raw: String
)

data class NamespaceEntry(
    val prefix: String,
    val delimiter: String?
)

data class MailboxStatus(
    val mailbox: String,
    val readOnly: Boolean
)

data class MailboxStats(
    val mailbox: String,
    val messages: Long?,
    val recent: Long?,
    val uidNext: Long?,
    val uidValidity: Long?,
    val unseen: Long?,
    val highestModSeq: Long?,
    val raw: String
)

data class SyncRequest(
    val mailbox: String = "INBOX",
    val knownUidValidity: Long? = null,
    val lastUid: Long? = null,
    val lastModSeq: Long? = null,
    val knownUidSet: String = ""
)

data class SyncResult(
    val mailbox: String,
    val uidValidity: Long?,
    val uidNext: Long?,
    val highestModSeq: Long?,
    val requiresFullResync: Boolean,
    val newUids: List<Long>,
    val changedUids: List<Long>,
    val vanishedUids: List<Long>
)

data class LocalMessageRecord(
    val accountId: String,
    val mailbox: String,
    val uid: Int,
    val uidValidity: Long? = null,
    val modSeq: Long? = null,
    val flags: List<String> = emptyList(),
    val seen: Boolean = false,
    val answered: Boolean = false,
    val flagged: Boolean = false,
    val deleted: Boolean = false,
    val draft: Boolean = false,
    val size: Int? = null,
    val internalDate: String? = null,
    val subject: String? = null,
    val from: String? = null,
    val to: List<String> = emptyList(),
    val cc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val messageId: String? = null,
    val headers: List<MessageHeader> = emptyList(),
    val listUnsubscribe: List<String> = emptyList(),
    val listUnsubscribePost: String? = null,
    val date: String? = null,
    val preview: String? = null,
    val text: String? = null,
    val html: String? = null,
    val attachmentCount: Int = 0,
    val updatedAtMs: Long = 0
)

data class LocalSearchRequest(
    val accountId: String,
    val mailbox: String? = null,
    val query: String = "",
    val includeDeleted: Boolean = false,
    val limit: Int? = null,
    val offset: Int = 0
)

data class LocalMailboxState(
    val accountId: String,
    val mailbox: String,
    val uidValidity: Long? = null,
    val uidNext: Long? = null,
    val highestModSeq: Long? = null,
    val knownUidSet: String = "",
    val updatedAtMs: Long = 0
)

data class OfflineOperationRequest(
    val accountId: String,
    val kind: OfflineOperationKind,
    val mailbox: String = "INBOX",
    val uidSet: String? = null,
    val targetMailbox: String? = null,
    val flag: String? = null,
    val enabled: Boolean? = null,
    val expunge: Boolean = false,
    val payloadJson: String? = null,
    val baseUidValidity: Long? = null,
    val baseModSeq: Long? = null
)

enum class OfflineOperationKind {
    MARK_READ,
    FLAG,
    MOVE,
    DELETE,
    SAVE_DRAFT,
    SEND
}

enum class OfflineOperationStatus {
    PENDING,
    APPLIED,
    CONFLICTED,
    FAILED
}

data class OfflineOperation(
    val id: Long,
    val accountId: String,
    val kind: OfflineOperationKind,
    val mailbox: String,
    val uidSet: String?,
    val targetMailbox: String?,
    val flag: String?,
    val enabled: Boolean?,
    val expunge: Boolean,
    val payloadJson: String?,
    val baseUidValidity: Long?,
    val baseModSeq: Long?,
    val status: OfflineOperationStatus,
    val attempts: Int,
    val lastError: String?,
    val createdAtMs: Long,
    val updatedAtMs: Long
)

data class OfflineReplayResult(
    val accountId: String,
    val attempted: Int,
    val applied: Int,
    val conflicted: Int,
    val failed: Int,
    val remainingPending: Int
)

data class MailboxQuota(
    val mailbox: String,
    val roots: List<String>,
    val resources: List<QuotaResource>,
    val raw: String
)

data class QuotaResource(
    val root: String,
    val name: String,
    val usage: Long,
    val limit: Long
)

data class FetchQuery(
    val mailbox: String = "INBOX",
    val uidSet: String = "1:*",
    val limit: Int = 50,
    val includePreview: Boolean = true
)

data class SearchRequest(
    val mailbox: String = "INBOX",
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
    val since: String? = null,
    val before: String? = null,
    val on: String? = null,
    val sentSince: String? = null,
    val sentBefore: String? = null,
    val sentOn: String? = null,
    val larger: Int? = null,
    val smaller: Int? = null,
    val keywords: List<String> = emptyList(),
    val unkeywords: List<String> = emptyList()
)

data class SortRequest(
    val search: SearchRequest = SearchRequest(),
    val criteria: List<SortCriterion> = listOf(SortCriterion.DATE),
    val reverse: Boolean = false,
    val charset: String = "UTF-8"
)

enum class SortCriterion {
    ARRIVAL,
    CC,
    DATE,
    FROM,
    SIZE,
    SUBJECT,
    TO
}

data class ThreadRequest(
    val search: SearchRequest = SearchRequest(),
    val algorithm: ThreadAlgorithm = ThreadAlgorithm.REFERENCES,
    val charset: String = "UTF-8"
)

enum class ThreadAlgorithm {
    ORDERED_SUBJECT,
    REFERENCES,
    REFS
}

data class MessageThread(
    val uid: Long,
    val children: List<MessageThread>
)

data class BodyOptions(
    val mailbox: String = "INBOX",
    val markSeen: Boolean = false,
    val includeRaw: Boolean = false,
    val cryptoVerification: CryptoVerificationOptions? = null,
    val cryptoDecryption: CryptoDecryptionOptions? = null
)

data class AttachmentChunkRequest(
    val mailbox: String = "INBOX",
    val markSeen: Boolean = false,
    val offset: Int = 0,
    val length: Int = 256 * 1024,
    val cryptoDecryption: CryptoDecryptionOptions? = null
)

data class IdleRequest(
    val mailbox: String = "INBOX",
    val timeoutMs: Long = 60_000,
    val maxEvents: Int = 20
)

data class MessageSummary(
    val seq: Int,
    val uid: Int?,
    val flags: List<String> = emptyList(),
    val seen: Boolean = false,
    val answered: Boolean = false,
    val flagged: Boolean = false,
    val deleted: Boolean = false,
    val draft: Boolean = false,
    val size: Int? = null,
    val internalDate: String? = null,
    val subject: String?,
    val from: String?,
    val to: List<String> = emptyList(),
    val cc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val messageId: String? = null,
    val headers: List<MessageHeader> = emptyList(),
    val listUnsubscribe: List<String> = emptyList(),
    val listUnsubscribePost: String? = null,
    val date: String?,
    val preview: String?,
    val attachmentCount: Int,
    val crypto: MessageCryptoStatus = MessageCryptoStatus()
)

data class MessageHeader(
    val name: String,
    val value: String
)

data class AttachmentInfo(
    val index: Int,
    val filename: String?,
    val contentType: String?,
    val contentId: String?,
    val size: Int,
    val inline: Boolean
)

data class AttachmentData(
    val uid: Int,
    val index: Int,
    val filename: String?,
    val contentType: String?,
    val contentId: String?,
    val size: Int,
    val inline: Boolean,
    val base64: String
)

data class AttachmentChunk(
    val uid: Int,
    val index: Int,
    val filename: String?,
    val contentType: String?,
    val contentId: String?,
    val size: Int,
    val inline: Boolean,
    val offset: Int,
    val length: Int,
    val eof: Boolean,
    val base64: String
)

data class MessageBody(
    val uid: Int,
    val subject: String?,
    val from: String?,
    val to: List<String>,
    val cc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val messageId: String? = null,
    val inReplyTo: List<String> = emptyList(),
    val references: List<String> = emptyList(),
    val headers: List<MessageHeader> = emptyList(),
    val listUnsubscribe: List<String> = emptyList(),
    val listUnsubscribePost: String? = null,
    val date: String?,
    val text: String?,
    val html: String?,
    val textParts: List<String> = emptyList(),
    val htmlParts: List<String> = emptyList(),
    val attachments: List<AttachmentInfo>,
    val crypto: MessageCryptoStatus = MessageCryptoStatus(),
    val raw: String
)

data class MailboxChanges(
    val mailbox: String,
    val timedOut: Boolean,
    val events: List<MailboxChangeEvent>
)

data class MailboxChangeEvent(
    val kind: MailboxChangeKind,
    val raw: String
)

enum class MailboxChangeKind {
    EXISTS,
    EXPUNGE,
    FETCH,
    RECENT,
    OTHER
}

enum class MessageFlag(val imapName: String) {
    SEEN("\\Seen"),
    ANSWERED("\\Answered"),
    FLAGGED("\\Flagged"),
    DELETED("\\Deleted"),
    DRAFT("\\Draft")
}

data class CopyResult(
    val targetMailbox: String,
    val copied: Boolean,
    val response: String
)
