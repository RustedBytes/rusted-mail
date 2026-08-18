# Turso Cloud Management

[← Kotlin API guide](../API.md)

Use the optional Android client for Turso Cloud organization and database management.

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

`TursoCloudApiConfig` accepts either `org` or `orgId`. API tokens and remote encryption keys remain app-owned secrets; store them with Android Keystore or your app's existing secret-management path.
