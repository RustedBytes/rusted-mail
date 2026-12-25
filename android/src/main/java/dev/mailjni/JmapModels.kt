package dev.mailjni

data class JmapConfig(
    val url: String,
    val credential: Credential,
    val username: String? = null,
    val timeoutMs: Long = 30_000,
    val acceptInvalidCerts: Boolean = false,
    val trustedHosts: List<String> = emptyList(),
    val defaultAccountId: String? = null
)

data class JmapOpenSessionResult(
    val sessionId: Long,
    val defaultAccountId: String
)

data class JmapSessionInfo(
    val sessionId: Long,
    val username: String,
    val sessionUrl: String,
    val defaultAccountId: String,
    val state: String,
    val apiUrl: String,
    val downloadUrl: String,
    val uploadUrl: String,
    val eventSourceUrl: String,
    val capabilities: List<String>,
    val accounts: List<JmapAccountInfo>
)

data class JmapAccountInfo(
    val id: String,
    val name: String,
    val isPersonal: Boolean,
    val isReadOnly: Boolean,
    val capabilities: List<String>
)

data class JmapMailboxQueryRequest(
    val role: JmapMailboxRole? = null,
    val name: String? = null,
    val parentId: String? = null,
    val isSubscribed: Boolean? = null,
    val sortByName: Boolean = false
)

data class JmapMailboxCreateRequest(
    val name: String,
    val parentId: String? = null,
    val role: JmapMailboxRole? = null
)

enum class JmapMailboxRole {
    ARCHIVE,
    DRAFTS,
    IMPORTANT,
    INBOX,
    JUNK,
    SENT,
    TRASH,
    NONE
}

data class JmapMailbox(
    val id: String,
    val name: String?,
    val parentId: String?,
    val role: String?,
    val sortOrder: Int,
    val totalEmails: Int,
    val unreadEmails: Int,
    val totalThreads: Int,
    val unreadThreads: Int,
    val isSubscribed: Boolean,
    val rights: JmapMailboxRights?
)

data class JmapMailboxRights(
    val mayReadItems: Boolean,
    val mayAddItems: Boolean,
    val mayRemoveItems: Boolean,
    val maySetSeen: Boolean,
    val maySetKeywords: Boolean,
    val mayCreateChild: Boolean,
    val mayRename: Boolean,
    val mayDelete: Boolean,
    val maySubmit: Boolean
)

data class JmapEmailQueryRequest(
    val inMailbox: String? = null,
    val text: String? = null,
    val from: String? = null,
    val to: String? = null,
    val subject: String? = null,
    val body: String? = null,
    val hasKeyword: String? = null,
    val notKeyword: String? = null,
    val hasAttachment: Boolean? = null,
    val after: Long? = null,
    val before: Long? = null,
    val minSize: Int? = null,
    val maxSize: Int? = null,
    val sort: List<JmapEmailSort> = emptyList(),
    /** Reverses every [sort] property. */
    val descending: Boolean = false,
    /** Zero-based index of the first result; negative values count from the end. */
    val position: Int? = null,
    val limit: Int? = null,
    /** Requests [JmapQueryResult.total], which can be slow on the server. */
    val calculateTotal: Boolean = false
)

enum class JmapEmailSort {
    RECEIVED_AT,
    SENT_AT,
    FROM,
    TO,
    SUBJECT,
    SIZE
}

data class JmapQueryResult(
    val accountId: String,
    val queryState: String,
    val canCalculateChanges: Boolean,
    val position: Int,
    val total: Int?,
    val limit: Int?,
    val ids: List<String>
)

data class JmapEmail(
    val id: String,
    val blobId: String?,
    val threadId: String?,
    val mailboxIds: List<String>,
    val keywords: List<String>,
    val size: Int,
    val receivedAt: Long?,
    val sentAt: Long?,
    val messageId: List<String>,
    val inReplyTo: List<String>,
    val references: List<String>,
    val from: List<JmapEmailAddress>,
    val to: List<JmapEmailAddress>,
    val cc: List<JmapEmailAddress>,
    val bcc: List<JmapEmailAddress>,
    val replyTo: List<JmapEmailAddress>,
    val subject: String?,
    val preview: String?,
    val hasAttachment: Boolean,
    val textBody: List<JmapEmailBodyPart>,
    val htmlBody: List<JmapEmailBodyPart>,
    val attachments: List<JmapEmailBodyPart>
)

data class JmapEmailAddress(
    val name: String?,
    val email: String
)

data class JmapEmailBodyPart(
    val partId: String?,
    val blobId: String?,
    val size: Int,
    val name: String?,
    val contentType: String?,
    val charset: String?,
    val disposition: String?,
    val contentId: String?
)

data class JmapEmailImportRequest(
    val rawBase64: String,
    val mailboxIds: List<String>,
    val keywords: List<String> = emptyList(),
    val receivedAt: Long? = null
)

data class JmapEmailSetMailboxesRequest(
    val mailboxIds: List<String>
)

data class JmapEmailSetKeywordsRequest(
    val keywords: List<String>
)
