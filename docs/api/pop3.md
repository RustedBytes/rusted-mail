# POP3

[← Kotlin API guide](../API.md)

`Pop3Client` is the retrieval-only Kotlin client. Each instance owns one
authenticated, stateful POP3 session and should be closed by its lifecycle
owner.

```kotlin
val client = Pop3Client.open(
    Pop3Config(
        email = "alice@example.com",
        username = "alice@example.com",
        credential = Credential.Password(appPassword),
        server = Pop3ServerConfig(
            host = "pop.example.com",
            port = 995,
            tls = Pop3TlsMode.Tls
        )
    )
)

try {
    val status = client.status()
    val messages = client.list()
    val parsed = messages.firstOrNull()?.let {
        client.retrieve(it.sequenceNumber, BodyOptions(includeRaw = false))
    }
    val original = messages.firstOrNull()?.let {
        client.retrieveRaw(it.sequenceNumber)
    }
    client.noop()
} finally {
    client.close()
}
```

Use `Pop3TlsMode.Tls` for implicit TLS, normally on port 995, or
`Pop3TlsMode.StartTls` for an STLS upgrade, normally on port 110.
`Pop3TlsMode.PlainText` exposes credentials and message content and is intended
only for explicitly trusted, isolated test servers such as the checked-in
Stalwart E2E fixture.

POP3 message numbers are one-based and valid only within the current session.
`list()` combines LIST sizes with UIDL identifiers when the server supports
UIDL. `retrieve()` returns a shared `MessageBody` model; `retrieveRaw()` returns
the original RFC 5322 bytes.

`delete(sequenceNumber)` issues DELE, which marks the message for deletion.
The server commits marked deletions only after a successful `close()`/QUIT.
Call `reset()` before closing to clear every deletion mark made in the current
session.

After a timeout, a cancelled call, or an oversized reply the session is unusable
and later calls fail: open a new one. Pending deletions are not committed then.

POP3 currently supports USER/PASS credentials. OAuth credentials fail with the
stable `UNSUPPORTED_AUTH` error code. `Pop3Client` is intentionally separate
from `MailManager`, whose synchronization model is mailbox-oriented and backed
by IMAP or JMAP.
