# Storage and Offline Operation

[← Kotlin API guide](../API.md)

Configure encrypted account storage, credentials, the local message cache, and the offline operation queue.

## Encrypted Turso Store

The optional `dev.mailjni.turso` package provides safer typed helpers.

```kotlin
val storeConfig = EncryptedMailStoreConfig(
    mode = EncryptedMailStoreMode.LocalEncrypted,
    path = File(context.filesDir, "mail.db").absolutePath,
    hexKey = hexKeyFromAndroidKeystore,
    cipher = TursoCipher.Aegis256
)

val runtimeConfig = RuntimeConfig(logLevel = "info").withTursoStore(storeConfig)
MailClient.init(runtimeConfig)
```

Initialize the runtime before constructing workflows that call store methods.
Use an app-private/no-backup path and keep the 32-byte key (64 hex characters)
in Android Keystore-backed application storage, not beside the database.

Store modes:

```kotlin
enum class EncryptedMailStoreMode {
    LocalEncrypted, // encrypted local Turso DB
    CloudSync,      // local-first Turso Cloud sync
    CloudRemote     // remote passthrough mode
}
```

Local ciphers:

```kotlin
enum class TursoCipher {
    Aegis256,
    Aegis256X2,
    Aegis128L,
    Aegis128X2,
    Aegis128X4,
    Aes256Gcm,
    Aes128Gcm
}
```

Cloud sync config:

```kotlin
val cloudConfig = EncryptedMailStoreConfig(
    mode = EncryptedMailStoreMode.CloudSync,
    path = File(context.filesDir, "mail-sync.db").absolutePath,
    cloud = TursoCloudStoreConfig(
        remoteUrl = "libsql://your-database.turso.io",
        authToken = tursoAuthToken,
        remoteEncryptionKeyBase64 = remoteEncryptionKeyBase64,
        remoteEncryptionCipher = TursoRemoteCipher.Aes256Gcm
    )
)
```

The typed cloud configuration requires `remoteEncryptionKeyBase64`, because
account credentials may be part of synchronized data. Cloud sync is explicit;
there is no automatic background sync.

The default native build is rustls-only. Turso's Rust `sync` feature currently pulls a native-tls transport, so `CloudSync` and `CloudRemote` require building the Rust crate with `--features turso-native-sync`. Keep the default build for Android rustls-only artifacts.

```kotlin
val accountStore = EncryptedMailAccountStore()

accountStore.syncPull()
accountStore.syncPush()
accountStore.syncCheckpoint()
```

`CloudSync` uses a local database file and explicit push/pull. `CloudRemote` uses remote passthrough behavior and is intended for online storage access. Without `turso-native-sync`, these modes validate configuration and then report that sync is unavailable.

## Account Storage

`EncryptedMailAccountStore` implements both:

```kotlin
interface MailAccountRepository
interface MailCredentialProvider
```

Create the store and use it for both account profiles and credentials:

```kotlin
val accountStore = EncryptedMailAccountStore()
val manager = MailManager(
    accountRepository = accountStore,
    stateStore = appStateStore,
    credentialProvider = accountStore,
    runtimeConfig = runtimeConfig
)
```

`ManagedMailAccount.imapClientOrNull()` and `jmapClientOrNull()` return `null`
by default, even after connection, so manager account ownership checks continue
to mediate operations. Construct `MailManager(..., exposeNativeClients = true)`
only for trusted escape-hatch code that will enforce its own account/session
ownership before using raw clients.

Insert an account with credentials:

```kotlin
val profile = MailAccountProfile(
    id = "personal",
    email = "user@example.com",
    displayName = "Personal",
    protocol = MailProtocolConfig.ImapSmtp(
        username = "user@example.com",
        imap = ServerConfig("imap.example.com", 993, TlsMode.Tls),
        smtp = ServerConfig("smtp.example.com", 587, TlsMode.StartTls)
    )
)

accountStore.upsertAccount(
    profile = profile,
    credential = Credential.Password(appPassword)
)
```

For OAuth:

```kotlin
accountStore.upsertAccount(
    profile = profile,
    credential = Credential.OAuth(accessToken)
)
```

Update a credential:

```kotlin
accountStore.updateCredential("personal", Credential.OAuth(newAccessToken))
```

Load accounts from the native store into the observable flow:

```kotlin
accountStore.refresh()
accountStore.observeAccounts().collect { accounts ->
    // Render account list.
}
```

Call `refresh()` after runtime initialization to populate the observable flow
from native storage. Writes update the store and the flow; callers should still
surface write failures instead of assuming an in-memory update was persisted.

`EncryptedMailAccountStore.refreshOAuthToken()` returns `null`. Apps that need OAuth refresh policy should refresh tokens themselves and call `updateCredential`.

## Local Cache and Offline Queue

The native local store is configured through `RuntimeConfig`. If `cacheFetchedMessages` is true, fetched summaries and bodies are cached when a local store is configured.

Manual local cache APIs:

```kotlin
MailClient.localUpsertMessages("personal", localMessages)

val cached = MailClient.localSearchMessages(
    LocalSearchRequest(
        accountId = "personal",
        mailbox = "INBOX",
        query = "alice report",
        limit = 50
    )
)

val message = MailClient.localGetMessage("personal", "INBOX", 42)
MailClient.localDeleteMessage("personal", "INBOX", 42)
```

Mailbox sync state:

```kotlin
MailClient.localSaveMailboxState(
    LocalMailboxState(
        accountId = "personal",
        mailbox = "INBOX",
        uidValidity = 99,
        uidNext = 1000,
        highestModSeq = 777,
        knownUidSet = "1:999"
    )
)

val state = MailClient.localGetMailboxState("personal", "INBOX")
```

Offline operations:

```kotlin
val op = MailClient.enqueueOfflineOperation(
    OfflineOperationRequest(
        accountId = "personal",
        kind = OfflineOperationKind.MARK_READ,
        mailbox = "INBOX",
        uidSet = "42",
        enabled = true,
        baseUidValidity = state.uidValidity,
        baseModSeq = state.highestModSeq
    )
)

val pending = MailClient.offlineOperations(
    accountId = "personal",
    status = OfflineOperationStatus.PENDING
)

val replay = client.replayOfflineQueue(accountId = "personal", maxOperations = 50)
```

Replay is not an exactly-once delivery guarantee. Persist and inspect operation
status, retain server conflict information, and design UI actions so a retry is
safe. A replay requires a connected client for the same account.

- Replays for one account run one at a time. An overlapping call waits and then
  processes whatever is still pending.
- If the connection or session is lost, replay stops early. The operation stays
  `PENDING` with `lastError` set, and `remainingPending` is greater than zero.
  Reconnect and replay again.
- A `SEND` whose connection fails is marked `FAILED`, because the server may
  already have accepted the message. Check the Sent mailbox or ask the user
  before queueing it again.
- If the process stops, or the call is cancelled, after the server accepted an
  operation but before its status was saved, the operation stays `PENDING` and
  the next replay repeats it. For `SEND` this can deliver a duplicate.
- Replaying an operation advances `baseModSeq` of later pending operations that
  shared its base, so only changes made elsewhere are reported as conflicts.

When a saved mailbox state changes `uidValidity`, messages cached for that
mailbox under the old value are removed, because their UIDs are no longer valid.

Convenience helpers:

```kotlin
MailClient.enqueueOfflineSend("personal", sendRequest)
MailClient.enqueueOfflineDraft("personal", sendRequest)
```
