package dev.mailjni

/** Transport security used for a POP3 connection. */
enum class Pop3TlsMode {
    Tls,
    StartTls,
    PlainText
}

/** POP3 endpoint settings. PlainText should only be used by isolated test services. */
data class Pop3ServerConfig(
    val host: String,
    val port: Int = 995,
    val tls: Pop3TlsMode = Pop3TlsMode.Tls,
    val timeoutMs: Long = 30_000
)

/** Credentials and endpoint for one POP3 mailbox. */
data class Pop3Config(
    val email: String,
    val credential: Credential,
    val server: Pop3ServerConfig,
    val username: String = email
)

/** Capabilities advertised by a POP3 server. */
data class Pop3Capabilities(
    val entries: List<String>,
    val uidl: Boolean,
    val top: Boolean,
    val user: Boolean,
    val starttls: Boolean
)

/** Message and octet totals currently visible in a POP3 session. */
data class Pop3MailboxStatus(
    val messageCount: Long,
    val totalOctets: Long
)

/** Metadata for one session-relative POP3 message number. */
data class Pop3MessageInfo(
    val sequenceNumber: Long,
    val octets: Long,
    val uniqueId: String?
)

/** A retrieved POP3 message and its parsed RFC 5322/MIME body. */
data class Pop3Message(
    val info: Pop3MessageInfo,
    val body: MessageBody
)
