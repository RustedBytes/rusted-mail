# IMAP and SMTP

[← Kotlin API guide](../API.md)

Use the low-level mail client for provider discovery, mailbox access, message retrieval, mutations, and delivery.

## Core Mail Client

`MailClient` is the low-level IMAP/SMTP client. Each instance owns one native
IMAP session and is not an account registry. Keep it scoped to the account that
created it and close it when finished.

Open a session:

```kotlin
val client = MailClient.open(
    AccountConfig(
        email = "user@example.com",
        username = "user@example.com",
        credential = Credential.Password(appPassword),
        imap = ServerConfig("imap.example.com", 993, TlsMode.Tls),
        smtp = ServerConfig("smtp.example.com", 587, TlsMode.StartTls)
    )
)
```

Close the session:

```kotlin
client.close()
```

Use `try`/`finally` around longer-lived direct-client work. Closing a client
invalidates its session; subsequent calls return a `NOT_FOUND` error.

Credential types:

```kotlin
sealed interface Credential {
    data class Password(val secret: String) : Credential
    data class OAuth(val accessToken: String) : Credential
}
```

TLS modes:

```kotlin
enum class TlsMode {
    Tls,
    StartTls
}
```

Provider presets:

```kotlin
val preset = MailClient.providerPreset("gmail.com")
val discovered = MailClient.autodiscoverProvider("user@example.com")
```

`providerPreset` only checks built-in presets. `autodiscoverProvider` first
checks those presets, then tries Thunderbird-compatible autoconfig, the
Thunderbird ISPDB, DNS SRV records, and common IMAP/SMTP host probes. Discovery
returns IMAP/SMTP settings and a `ProviderDiscoverySource`; it does not
authenticate or validate credentials.

## Mailboxes

```kotlin
val mailboxes = client.listMailboxes()
val subscribed = client.listSubscribedMailboxes()
val special = client.discoverSpecialFolders()

client.createMailbox("Projects")
client.renameMailbox("Projects", "Archive/Projects")
client.subscribeMailbox("Archive/Projects", subscribed = true)
client.deleteMailbox("Archive/Projects")
```

Mailbox metadata:

```kotlin
val capabilities = client.capabilities(refresh = true)
val namespace = client.namespace()
val stats = client.mailboxStats("INBOX")
val quota = client.mailboxQuota("INBOX")
val status = client.selectMailbox("INBOX", readOnly = true)
```

## Fetching Mail

Fetch summaries:

```kotlin
val summaries = client.fetchMessages(
    FetchQuery(
        mailbox = "INBOX",
        uidSet = "1:*",
        limit = 50,
        includePreview = true
    )
)
```

Fetch a message body:

```kotlin
val body = client.fetchMessageBody(
    uid = 42,
    options = BodyOptions(mailbox = "INBOX", markSeen = false)
)
```

Android `BodyOptions` defaults `includeRaw = false` so full raw MIME is not
returned in normal body responses. Set `includeRaw = true` only for trusted
diagnostic/export flows that genuinely need the complete raw message in the
native response envelope.

Fetch an attachment:

```kotlin
val attachment = client.fetchAttachment(uid = 42, index = 0)
```

Stream attachment chunks:

```kotlin
client.streamAttachmentChunks(
    uid = 42,
    index = 0,
    request = AttachmentChunkRequest(length = 256 * 1024)
).collect { chunk ->
    output.write(Base64.decode(chunk.base64, Base64.DEFAULT))
}
```

`offset` and `length` describe decoded attachment bytes. Decode each chunk
independently; do not concatenate padded Base64 strings and decode them as one
payload. Collection stops after the first chunk whose `eof` is `true`.

## Search, Sort, and Thread

Search UIDs:

```kotlin
val uids = client.search(
    SearchRequest(
        mailbox = "INBOX",
        from = "alice@example.com",
        subject = "report",
        seen = false
    )
)
```

Sorted search:

```kotlin
val sorted = client.sortedSearch(
    SortRequest(
        search = SearchRequest(mailbox = "INBOX", query = "invoice"),
        criteria = listOf(SortCriterion.DATE),
        reverse = true
    )
)
```

Thread messages:

```kotlin
val threads = client.thread(
    ThreadRequest(
        search = SearchRequest(mailbox = "INBOX"),
        algorithm = ThreadAlgorithm.REFERENCES
    )
)
```

## Mailbox Change Watching

Wait once:

```kotlin
val changes = client.waitForMailboxChanges(
    IdleRequest(mailbox = "INBOX", timeoutMs = 60_000, maxEvents = 20)
)
```

Continuous flow:

```kotlin
client.watchMailboxEvents(IdleRequest(mailbox = "INBOX")).collect { event ->
    // Refresh affected mailbox data.
}
```

## Message Mutations

```kotlin
client.markRead(uidSet = "42", read = true, mailbox = "INBOX")
client.markStarred(uidSet = "42", starred = true)
client.markAnswered(uidSet = "42", answered = true)
client.markDeleted(uidSet = "42", deleted = true)
client.flag(uidSet = "42", flag = "\\Custom", enabled = true)

client.copy(uidSet = "42", targetMailbox = "Archive")
client.move(uidSet = "42", targetMailbox = "Archive")
client.archive(uidSet = "42")
client.markSpam(uidSet = "42")
client.moveToTrash(uidSet = "42")
client.delete(uidSet = "42", expunge = false)
client.expunge()
```

UID sets accept common IMAP shapes such as `"42"`, `"1:10"`, or `"1,4,9"`.
Mutation methods default to `INBOX`; pass `mailbox`/`sourceMailbox` explicitly
when IDs came from another mailbox. `copy` returns UID mapping information when
the server supplies it, while `move` returns only after the move operation has
completed.

## Sending Mail

Sending requires a non-null SMTP configuration on the account used to open the
client. A successful SMTP submission does not place a copy in Sent; use
`sendAndSave` when the application wants the library to discover the Sent
mailbox and append a copy. The Sent mailbox is resolved before submission, so a
missing one fails without sending. If the append fails after the server has
accepted the message, the call still succeeds with `appended = false` and the
reason in `appendResponse`: do not send the message again.

The configured `timeoutMs` applies to each SMTP command. Uploading the message
and waiting for its final confirmation has a longer deadline of at least 10
minutes (RFC 5321 section 4.5.3.2), because giving up early causes duplicates.

A `Message-ID` is generated in the sender's domain unless one is supplied.
Message identifiers are accepted with or without angle brackets, so values from
a fetched `MessageBody` can be passed to `sendReply` directly.

Send:

```kotlin
val result = client.send(
    SendRequest(
        to = listOf("recipient@example.com"),
        subject = "Hello",
        text = "Sent through mail-jni."
    )
)
```

Send and save:

```kotlin
val saved = client.sendAndSave(
    SendRequest(
        to = listOf("recipient@example.com"),
        subject = "Report",
        html = "<p>Attached.</p>",
        attachments = listOf(
            SendAttachment(
                filename = "report.pdf",
                contentType = "application/pdf",
                path = cachedFile.absolutePath
            )
        )
    )
)
```

Attachments can use either `base64` or an app-readable file `path`. File paths
are useful when the app has copied a `content://` URI into its cache. Do not
populate `path` from untrusted input; disable paths with
`sending.allowAttachmentPaths = false` or set `sending.attachmentRoot` when
exposing send APIs to WebViews, plugins, imports, or IPC. When
`sending.attachmentRoot` is set, native code requires it to be a directory and
canonicalizes attachment paths under that root before size checks and message
composition.

Protected mail fields:

```kotlin
val signed = SendRequest(
    to = listOf("recipient@example.com"),
    subject = "Signed message",
    text = "This message requires signing.",
    crypto = OutboundCrypto(
        protocol = CryptoProtocol.OPENPGP,
        mode = OutboundCryptoMode.SIGN,
        signer = CryptoSigner(
            privateMaterial = CryptoKeyMaterial(
                format = CryptoKeyFormat.ARMORED,
                value = armoredPrivateKey,
                passphrase = keyPassphrase
            )
        ),
        detachedSignature = true
    )
)
```

`OutboundCrypto` supports `SMIME` and `OPENPGP` with `SIGN`, `ENCRYPT`, and
`SIGN_AND_ENCRYPT` modes. Key material is supplied per request and is not
persisted by the native library. `OPENPGP` is implemented with Sequoia's
RustCrypto backend. `SMIME` is compiled without OpenSSL and uses pure-Rust
CMS/S/MIME crates for opaque signed-data signing, detached multipart signing
when `detachedSignature = true`, recipient-certificate encryption, and
sign-then-encrypt composition. S/MIME signing accepts RSA PKCS#8/PKCS#1, P-256
PKCS#8, and P-384 PKCS#8 private keys; encrypted PKCS#8 keys are supported when
`CryptoKeyMaterial.passphrase` is supplied. Unsupported private-key formats or
algorithms fail with `MailErrorCode.CRYPTO`; the library does not silently send
an unprotected message.

Message-level OpenPGP and S/MIME are preview features in this crate. They depend
on upstream OpenPGP, CMS/ASN.1, RSA, and ECC crates that still include
experimental, release-candidate, or variable-time cryptography components. Use
the default rustls-backed network TLS support for production transport security;
enable `crypto-openpgp` or `crypto-smime` only after app-level security review,
RustSec advisory review, and release-note monitoring for the pinned dependency
stack.

For inbound verification, `CryptoVerificationOptions.materials` can contain OpenPGP public certs, S/MIME signer leaf certificates, or S/MIME CA trust-anchor certificates. Only CA certificates (`basicConstraints` CA with `keyCertSign` when key usage is present, or self-signed X.509 version 1 roots) can vouch for other certificates; any other certificate only verifies its own signatures. Verification covers detached `multipart/signed` messages with exactly two parts and opaque S/MIME signed-data, whose content is unwrapped for display. A signed entity attached as a nested part is verified too, but the rest of the message is unsigned: `signatureStatus` reports the signature, `trustStatus` is never `TRUSTED`, `policyStatus` is never `SATISFIED`, and `errors` says that the signature covers only part of the message. When a S/MIME signer leaf certificate is supplied directly, the library verifies the CMS message digest and signature against that exact certificate without requiring a CA path, and rejects the signature if that certificate is expired or not yet valid. S/MIME signer certificates whose key usage excludes signatures, or whose extended key usage excludes email protection, make the signature `INVALID`. If the signer certificate contains email addresses and none matches the displayed `From` address (or `Sender`), the signature stays `VALID` but is not `TRUSTED`, and `errors` reports the mismatch. Apps can also persist account-scoped crypto trust records through `MailStoreClient.upsertCryptoTrustRecord`, `listCryptoTrustRecords`, and `deleteCryptoTrustRecord`. Trust records can be scoped to an account, contact, or domain; store only public verification material. During `fetchMessageBody`, persisted `TRUSTED`, `REJECTED`, and `REVOKED` records matching the session account, sender contact/domain, and detected crypto protocol are merged with request-scoped `cryptoVerification` options before verification. `PENDING` records are returned by list APIs as discovery candidates but are ignored for trust classification until the app promotes or rejects them.

Account bootstrap policy is managed through `MailStoreClient.upsertCryptoTrustPolicy` and `getCryptoTrustPolicy`. The default conservative policy creates pending candidates from TOFU signer evidence and valid Autocrypt headers, with WKD, OS CA import, and live revocation network checks controlled by the stored account policy. `MailStoreClient.importCryptoTrustAnchors` imports app-supplied enterprise or OS CA public anchors as persisted S/MIME trust-anchor records; private key material is rejected. Android apps can also call `MailStoreClient.importAndroidOsTrustAnchors` to explicitly extract public X.509 CA certificates from `AndroidCAStore` and persist them as `OS_CA` S/MIME anchors; system roots are imported by default, and user/profile roots require `includeUserInstalled = true`. WKD discovery, when enabled, uses HTTPS direct and advanced WKD URLs, requires the returned OpenPGP certificate to have a User ID for the sender address (so the `crypto-openpgp` feature is needed), and caches both successes and failures as trust records with discovery metadata.

For `VALID` signatures, OpenPGP signer IDs are the key ID and fingerprint of the key that verified the signature plus its certificate fingerprint. For other statuses they are the unauthenticated issuer hints from the signature, useful only for finding the missing key. S/MIME signer IDs include the certificate subject string and, when the signer certificate is available from the CMS message or supplied material, a `sha256:<hex>` certificate fingerprint and `issuerSerial:<issuer-sha256>:<serial-hex>` identifier. Prefer fingerprint forms for pinning expected signers. Fingerprint matching is case-insensitive and ignores common grouping separators such as spaces, colons, hyphens, and underscores; non-fingerprint subject strings must match exactly aside from case.

Inbound protected-message status is returned on fetched bodies. `CryptoVerificationOptions.secure(...)` is the recommended profile for security-sensitive UI. It requires the message to be signed, the signature to verify as `VALID`, and the signer to classify as `TRUSTED` through request-scoped IDs or persisted trust records. Use explicit `CryptoVerificationOptions(...)` only when the UI intentionally distinguishes advisory states such as valid-but-untrusted signatures.

```kotlin
val body = client.fetchMessageBody(
    uid = 42,
    options = BodyOptions(
        cryptoVerification = CryptoVerificationOptions.secure(
            materials = listOf(senderPublicKeyOrCertificate),
            trustedSignerIds = listOf(expectedFingerprintOrSubject),
            rejectedSignerIds = listOf(revokedOrBlockedFingerprint)
        ),
        cryptoDecryption = CryptoDecryptionOptions(
            materials = listOf(
                CryptoKeyMaterial(
                    format = CryptoKeyFormat.ARMORED,
                    value = armoredPrivateKey,
                    passphrase = keyPassphrase
                )
            )
        )
    )
)

when (body.crypto.signatureStatus) {
    CryptoSignatureStatus.VALID -> showVerified()
    CryptoSignatureStatus.INVALID -> showSignatureWarning()
    CryptoSignatureStatus.UNKNOWN_KEY -> requestSenderKey()
    else -> Unit
}

when (body.crypto.trustStatus) {
    CryptoTrustStatus.TRUSTED -> showExpectedSigner()
    CryptoTrustStatus.UNTRUSTED -> showUnexpectedSignerWarning()
    CryptoTrustStatus.REJECTED -> showRejectedSignerWarning()
    CryptoTrustStatus.UNKNOWN -> showValidButUnclassifiedSigner()
    CryptoTrustStatus.UNVERIFIED -> showSignatureWarning()
    CryptoTrustStatus.NOT_SIGNED -> Unit
}

when (body.crypto.policyStatus) {
    CryptoPolicyStatus.SATISFIED -> showCryptoPolicySatisfied()
    CryptoPolicyStatus.FAILED -> showCryptoPolicyFailure(body.crypto.errors)
    CryptoPolicyStatus.NOT_CONFIGURED -> Unit
}
```

`signatureStatus` is the cryptographic result. `trustStatus` is a classification based on persisted matching trust records plus request-scoped `trustedSignerIds` and `rejectedSignerIds`. Rejected or revoked signer IDs use the same matching rules as trusted IDs and take precedence over trusted matches. Persisted S/MIME trust anchors and intermediates are supplied to chain verification for matching account/contact/domain scopes. `policyStatus` evaluates optional request-scoped requirements:

- `requireSigned`: the message must be signed.
- `requireValidSignature`: the signature must verify as `VALID`.
- `requireTrustedSigner`: `trustStatus` must be `TRUSTED`.
- `rejectedSignerIds` or matching persisted `REJECTED`/`REVOKED` records: any matching valid signer is reported as `REJECTED` and fails policy.

When a configured policy fails, `body.crypto.policyStatus` is `FAILED` and `body.crypto.errors` contains the failed requirement. Persisted `REJECTED`/`REVOKED` records always win. When account revocation policy is enabled, persisted OCSP/CRL source records with `sourceUri` are fetched with the configured timeout and cached by record. Only plain-text status responses such as `good`, `revoked`, or `unknown` are understood, for example from an application-controlled status service; real DER or PEM OCSP responses and CRLs are not parsed and count as `UNSUPPORTED`. A `REVOKED` response maps to `CryptoTrustStatus.REJECTED`. Under `HARD_FAIL` every other status except `GOOD` fails the policy, whether fresh or cached; under `SOFT_FAIL` those are ignored. The library does not provide Android KeyStore-backed signing callbacks.

Encrypted inbound messages are detected through `body.crypto.encrypted`. OpenPGP PGP/MIME encrypted bodies are decrypted for text/html extraction when `BodyOptions.cryptoDecryption` contains matching armored private key material, including common multipart messages that attach the protected `multipart/encrypted` entity as a part. S/MIME `authEnveloped-data` messages using RSA key transport or EC P-256/P-384 key agreement are decrypted when matching PEM or DER private key material is supplied, including common multipart messages that attach the protected `application/pkcs7-mime` / `.p7m` entity as a part; include the recipient certificate as another material when the request contains multiple S/MIME private keys so recipient matching is deterministic. Expired or revoked OpenPGP keys can still decrypt. AES-CBC `enveloped-data` has no integrity protection, which `body.crypto.errors` reports. When decrypted content is itself signed, as signed MIME or as a signature inside the encrypted OpenPGP message, the library applies `cryptoVerification` to it and preserves `body.crypto.encrypted = true` because the original message was protected. Unsupported S/MIME recipient algorithms fail closed with `MailErrorCode.CRYPTO`.
Message summaries also expose `summary.crypto` when MIME headers are available, so list views can show signed/encrypted indicators before fetching the full body.

Replies and forwards:

```kotlin
client.sendReply(
    ReplyRequest(
        originalMessageId = "<message@example.com>",
        to = listOf("sender@example.com"),
        subject = "Re: Hello",
        text = "Thanks."
    )
)

client.sendForward(
    ForwardRequest(
        originalSubject = "Hello",
        to = listOf("other@example.com"),
        text = "FYI"
    )
)
```

Drafts:

```kotlin
client.saveDraft(sendRequest)
client.saveReplyDraft(replyRequest)
client.saveForwardDraft(forwardRequest)
```

Drafts keep their `Bcc` recipients and may have no recipients at all. Sent
messages never carry a `Bcc` header.
