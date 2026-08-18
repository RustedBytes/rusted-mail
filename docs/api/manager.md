# MailManager

[← Kotlin API guide](../API.md)

Use the higher-level, account-oriented API to coordinate stored accounts and protocol clients.

## MailManager

`MailManager` is the higher-level account-oriented API. It works with either app-owned repositories or `EncryptedMailAccountStore`.

```kotlin
val manager = MailManager(
    accountRepository = accountStore,
    stateStore = appStateStore,
    credentialProvider = accountStore,
    runtimeConfig = runtimeConfig
)

manager.initialize()
```

Initialization is idempotent for one manager and installs its process-wide
`RuntimeConfig`. If direct `MailClient` or store calls happen first, initialize
the runtime explicitly with the same configuration.

Raw native clients are hidden by default. If trusted integration code needs
direct `MailClient` or `JmapClient` access, pass `exposeNativeClients = true`
when constructing `MailManager`; those direct clients bypass manager-level
account ownership checks.

Observe and manage accounts:

```kotlin
manager.observeAccounts().collect { accounts -> }
manager.upsertAccount(profile)
manager.removeAccount("personal")
```

Connect and operate on an account:

```kotlin
val account = manager.account("personal")

when (val state = account.connect()) {
    is AccountConnectionState.Connected -> Unit
    is AccountConnectionState.Failed -> throw state.error
    else -> Unit
}

val mailboxes = account.refreshMailboxes()
account.syncMailbox("INBOX", SyncMode.Incremental)

val results = account.search(UnifiedSearchRequest(mailboxId = "INBOX", query = "report"))
val messageId = results.first().id
val body = account.getMessage(
    messageId,
    cryptoVerification = CryptoVerificationOptions(
        materials = listOf(senderPublicKeyOrCertificate)
    ),
    cryptoDecryption = CryptoDecryptionOptions(
        materials = listOf(recipientPrivateKey)
    )
)

account.markRead(listOf(results.first().id), read = true)
account.flag(listOf(results.first().id), UnifiedFlag.FLAGGED, enabled = true)
account.move(listOf(results.first().id), targetMailboxId = "Archive")
account.delete(listOf(results.first().id), expunge = false)
```

Every `UnifiedMessageId` contains its owning account and protocol. Manager
operations validate that ownership before dispatch, so retain the identifier
returned by search/sync instead of rebuilding it from display data.

Send through manager:

```kotlin
account.send(
    UnifiedSendRequest(
        to = listOf("recipient@example.com"),
        subject = "Hello",
        text = "Hi",
        crypto = OutboundCrypto(
            protocol = CryptoProtocol.OPENPGP,
            mode = OutboundCryptoMode.SIGN,
            signer = CryptoSigner(
                privateMaterial = CryptoKeyMaterial(
                    format = CryptoKeyFormat.ARMORED,
                    value = armoredPrivateKey
                )
            )
        )
    )
)
```

Close:

```kotlin
account.close()
manager.closeAll()
```

`account.close()` closes only that account's active adapter. `closeAll()` closes
all active sessions but does not delete stored accounts, credentials, cached
messages, or queued operations.
