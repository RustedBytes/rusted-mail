# Turso Cloud Management

[← Kotlin API guide](../API.md)

Use the optional Android client for Turso Cloud organization and database
management. This is an administrative API, separate from the Turso-backed mail
store and its `syncPush`/`syncPull` operations.

## Turso Cloud Management Client

The optional `dev.mailjni.turso.cloud` package wraps the Turso Cloud management API for Android apps that need to create databases, groups, API tokens, and database auth tokens from Kotlin.

```kotlin
val turso = TursoCloudClient(
    TursoCloudApiConfig(
        token = tursoApiToken,
        org = "my-org"
    )
)

val locations = turso.locations.list()
val database = turso.databases.create(
    name = "mail-cache",
    options = TursoDatabaseCreateOptions(
        group = "default",
        remoteEncryption = TursoRemoteEncryption(
            encryptionKey = remoteEncryptionKeyBase64,
            encryptionCipher = "aes256gcm"
        )
    )
)
val token = turso.databases.createToken(database.name)
```

Database and group token creation returns secret JWT material. Move it to its
intended secure destination immediately, never log it, and do not retain it in
UI state or saved instance state.

`TursoCloudApiConfig` accepts either `org` or `orgId`. Prefer a trusted backend
for organization/database administration in production: embedding a
management token in an APK gives the device its privileges. If an app must call
this API directly, issue narrowly scoped, short-lived credentials and protect
them with Android Keystore or the app's existing secret-management path.
