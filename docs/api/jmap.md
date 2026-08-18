# JMAP

[← Kotlin API guide](../API.md)

Open JMAP sessions and manage mailboxes and messages through the typed Android client.

## JMAP Client

Open a JMAP session:

```kotlin
val jmap = JmapClient.open(
    JmapConfig(
        url = "https://jmap.example.com/.well-known/jmap",
        credential = Credential.OAuth(accessToken),
        username = "user@example.com"
    )
)
```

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
        sort = listOf(JmapEmailSort.RECEIVED_AT)
    )
)

val email = jmap.getEmail(query.ids.first())

jmap.setEmailKeyword(email.id, "\$seen", enabled = true)
jmap.setEmailKeywords(email.id, listOf("\$seen", "\$flagged"))
jmap.setEmailMailboxes(email.id, listOf("archive-mailbox-id"))
jmap.destroyEmail(email.id)
```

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

Close:

```kotlin
jmap.close()
```
