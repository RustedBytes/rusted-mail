package dev.mailjni

import kotlin.coroutines.Continuation

/** An authenticated, stateful POP3 session. */
class Pop3Client private constructor(private val sessionId: Long) {
    suspend fun capabilities(): Pop3Capabilities =
        call(MailNative::pop3Capabilities, MailJson::pop3Capabilities)

    suspend fun status(): Pop3MailboxStatus =
        call(MailNative::pop3Status, MailJson::pop3Status)

    suspend fun list(): List<Pop3MessageInfo> =
        call(MailNative::pop3List, MailJson::pop3Messages)

    suspend fun retrieve(
        sequenceNumber: Long,
        options: BodyOptions = BodyOptions()
    ): Pop3Message = nativeCall(
        start = { continuation ->
            MailNative.pop3Retrieve(
                sessionId,
                sequenceNumber,
                MailJson.bodyOptions(options),
                continuation
            )
        },
        parse = MailJson::pop3Message
    )

    suspend fun retrieveRaw(sequenceNumber: Long): ByteArray = nativeCall(
        start = { continuation ->
            MailNative.pop3RetrieveRaw(sessionId, sequenceNumber, continuation)
        },
        parse = MailJson::pop3Raw
    )

    suspend fun delete(sequenceNumber: Long) {
        nativeCall(
            start = { continuation ->
                MailNative.pop3Delete(sessionId, sequenceNumber, continuation)
            },
            parse = MailJson::unit
        )
    }

    suspend fun reset() = call(MailNative::pop3Reset, MailJson::unit)

    suspend fun noop() = call(MailNative::pop3Noop, MailJson::unit)

    /** Sends QUIT, committing messages marked by [delete], and closes the session. */
    suspend fun close() = call(MailNative::pop3CloseSession, MailJson::unit)

    private suspend fun <T> call(
        native: (Long, Continuation<String>) -> Long,
        parse: (String) -> T
    ): T = nativeCall(
        start = { continuation -> native(sessionId, continuation) },
        parse = parse
    )

    companion object {
        /** Opens and authenticates a POP3 session. */
        suspend fun open(config: Pop3Config): Pop3Client {
            val sessionId = nativeCall(
                start = { continuation ->
                    MailNative.pop3OpenSession(MailJson.pop3Config(config), continuation)
                },
                parse = MailJson::openSessionId
            )
            return Pop3Client(sessionId)
        }
    }
}
