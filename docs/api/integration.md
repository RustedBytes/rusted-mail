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

The logger is process-wide. Register it during application initialization and
avoid installing a callback tied to a short-lived Activity. The native layer
redacts known credential fields, but applications should still treat log
events as sensitive operational data and avoid forwarding debug logs in
production.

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

The provider is process-wide and synchronous from the native caller's point of
view. Return `null` when refresh is unavailable; do not retain the supplied
email or username beyond the refresh decision.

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
    CRYPTO,
    INVALID_REQUEST,
    NOT_FOUND,
    CANCELLED,
    SERVER,
    INTERNAL
}
```

`CANCELLED` represents cancellation reported through the native envelope.
Normal Kotlin coroutine cancellation can instead surface as
`CancellationException`; do not convert it into a generic mail failure.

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
