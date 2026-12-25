# JMAP

[← Kotlin API guide](../API.md)

Open JMAP sessions and manage mailboxes and messages through the typed Android
client. Each `JmapClient` owns one native session; close it when the owning
account or coroutine scope is finished.

## JMAP Client

Open a JMAP session:

```kotlin
val jmap = JmapClient.open(
    JmapConfig(
        url = "https://jmap.example.com",
        credential = Credential.OAuth(accessToken),
        username = "user@example.com"
    )
)
```

Pass either the HTTPS server base URL, to which the client appends
`/.well-known/jmap`, or the full URL of the session resource. A URL with any
other path is used exactly as given. Same-origin redirects are followed. A
redirect to another host is refused unless `trustedHosts` lists that host, which
then receives the account credentials.

Private/local targets are rejected by default, including hosts named by the
session resource; configure the runtime allowlist before opening the session
when an enterprise deployment intentionally uses them. The session resource must
use `https` URLs. Set `defaultAccountId` when the server advertises no primary
mail account.

Session and mailbox APIs:

```kotlin
val info = jmap.sessionInfo()
val refreshed = jmap.refreshSession()
val mailboxes = jmap.listMailboxes()
val inbox = jmap.getMailbox("mailbox-id")
val created = jmap.createMailbox(JmapMailboxCreateRequest(name = "Projects"))
jmap.renameMailbox(created.id, "Renamed")
jmap.deleteMailbox(created.id, deleteEmails = false)
```

Email APIs:

```kotlin
val query = jmap.queryEmails(
    JmapEmailQueryRequest(
        inMailbox = "mailbox-id",
        text = "invoice",
        sort = listOf(JmapEmailSort.RECEIVED_AT),
        descending = true, // newest first; the default is ascending
        position = 0,
        limit = 50,
        calculateTotal = true // otherwise query.total is null
    )
)

val email = jmap.getEmail(query.ids.first())

jmap.setEmailKeyword(email.id, "\$seen", enabled = true)
jmap.setEmailKeywords(email.id, listOf("\$seen", "\$flagged"))
jmap.setEmailMailboxes(email.id, listOf("archive-mailbox-id"))
jmap.destroyEmail(email.id)
```

Mailbox and email identifiers are opaque, account-scoped strings. Do not parse
them or reuse them with a different JMAP account. Update methods may return
`null` when the server reports no updated object representation.

Import raw email:

```kotlin
jmap.importEmail(
    JmapEmailImportRequest(
        rawBase64 = rawEmailBase64,
        mailboxIds = listOf("mailbox-id"),
        keywords = listOf("\$seen")
    )
)
```

`rawBase64` is the complete RFC 5322 message encoded as Base64. Its decoded size
is checked against `limits.maxMessageBytes`; avoid loading arbitrarily large or
untrusted input into memory before applying an app-side limit.

Close:

```kotlin
jmap.close()
```
