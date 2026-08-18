# Getting Started

[← Kotlin API guide](../API.md)

This guide documents the Android/Kotlin API exposed by `mail-jni`.

The library is split into three Android artifacts/modules:

- `:android`: core Kotlin API, JNI bindings, IMAP/SMTP/JMAP clients, manager contracts, and local/offline APIs.
- `:android-turso-store`: optional encrypted Turso-backed account and credential store for `MailManager`.
- `:android-turso-cloud`: optional Turso Cloud management API client backed by the native Rust HTTP client.

Native code is loaded with:

```kotlin
System.loadLibrary("mail_jni")
```

The AAR must include native libraries for the ABIs your app supports.

This guide gets an Android application from dependency setup to an encrypted, manager-backed account.

## Setup

For local project usage:

```kotlin
dependencies {
    implementation(project(":android"))
    implementation(project(":android-turso-store")) // optional
    implementation(project(":android-turso-cloud")) // optional
}
```

Initialize the native runtime once before opening sessions or using the native store:

```kotlin
MailClient.init(RuntimeConfig(logLevel = "debug"))
```

All native operations are suspend functions. Cancellation propagates to the native operation where supported.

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
account.connect()
account.syncMailbox("INBOX")
```
