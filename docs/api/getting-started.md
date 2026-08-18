# Getting Started

[← Kotlin API guide](../API.md)

This walkthrough configures an Android application with the encrypted local
store and the higher-level `MailManager`. The minimum supported Android API is
23.

The core module loads its native library automatically on first use. The
equivalent explicit call is:

```kotlin
System.loadLibrary("mail_jni")
```

Applications normally do not need to make that call themselves. The AAR must
include native libraries for the ABIs your app supports.

## Setup

For local project usage:

```kotlin
dependencies {
    implementation(project(":android"))
    implementation(project(":android-turso-store")) // used below
    implementation(project(":android-turso-cloud")) // only for Cloud management
}
```

The modules expose packages under `dev.mailjni`, `dev.mailjni.manager`,
`dev.mailjni.turso`, and `dev.mailjni.turso.cloud`.

Initialize the native runtime once before opening sessions or using the native store:

```kotlin
MailClient.init(RuntimeConfig(logLevel = "debug"))
```

Call initialization from a coroutine and do it before direct client or store
operations. `MailManager.initialize()` performs the same initialization with
the manager's `runtimeConfig`; do not initialize competing managers with
different runtime configurations.

All native operations are suspending. Coroutine cancellation requests native
operation cancellation where supported.

## Minimal Encrypted Manager Example

```kotlin
val storeConfig = EncryptedMailStoreConfig(
    path = File(context.filesDir, "mail.db").absolutePath,
    hexKey = hexKeyFromAndroidKeystore
)

val runtimeConfig = RuntimeConfig(logLevel = "info").withTursoStore(storeConfig)
val accountStore = EncryptedMailAccountStore()

MailClient.init(runtimeConfig)
accountStore.refresh()

val manager = MailManager(
    accountRepository = accountStore,
    stateStore = appStateStore,
    credentialProvider = accountStore,
    runtimeConfig = runtimeConfig
)

accountStore.upsertAccount(
    MailAccountProfile(
        id = "personal",
        email = "user@example.com",
        protocol = MailProtocolConfig.ImapSmtp(
            username = "user@example.com",
            imap = ServerConfig("imap.example.com", 993, TlsMode.Tls),
            smtp = ServerConfig("smtp.example.com", 587, TlsMode.StartTls)
        )
    ),
    Credential.Password(appPassword)
)

val account = manager.account("personal")
check(account.connect() is AccountConnectionState.Connected)
account.syncMailbox("INBOX")
```

The app owns `appStateStore`; it must implement `MailStateStore` for observable
mailbox/message state and sync checkpoints. `EncryptedMailAccountStore` owns
account profiles and credentials, while the manager owns active protocol
sessions. Call `account.close()` or `manager.closeAll()` when those sessions are
no longer needed.
