# Logging, OAuth, and Errors

[← Kotlin API guide](../API.md)

Integrate application logging and OAuth refresh, and handle the stable native error model.

## Logging

Raw JSON log events:

```kotlin
MailClient.setLogger { eventJson ->
    Log.d("MailJni", eventJson)
}
```

Structured events:

```kotlin
MailClient.setStructuredLogger { event ->
    Log.d("MailJni", "${event.level} ${event.message} ${event.fields}")
}
```

Clear logger:

```kotlin
MailClient.clearLogger()
```

## OAuth Refresh Hook

For low-level native mail operations, apps can register an OAuth token provider:

```kotlin
MailClient.setOAuthTokenProvider { email, username ->
    refreshAccessTokenFor(email, username)
}
```

Clear it:

```kotlin
MailClient.clearOAuthTokenProvider()
```

For `EncryptedMailAccountStore`, OAuth refresh policy is app-owned. Refresh the token in your app and call:

```kotlin
accountStore.updateCredential(accountId, Credential.OAuth(newAccessToken))
```

## Errors

Most failures are thrown as:

```kotlin
data class MailError(
    val code: MailErrorCode,
    override val message: String
) : RuntimeException(message)
```

Codes:

```kotlin
enum class MailErrorCode {
    NETWORK,
    TLS,
    AUTH,
    UNSUPPORTED_AUTH,
    INVALID_REQUEST,
    NOT_FOUND,
    CANCELLED,
    SERVER,
    INTERNAL
}
```

Example:

```kotlin
try {
    client.fetchMessages()
} catch (error: MailError) {
    when (error.code) {
        MailErrorCode.AUTH -> showLoginExpired()
        MailErrorCode.NETWORK -> showOfflineMessage()
        else -> throw error
    }
}
```
