# Runtime Configuration

[← Kotlin API guide](../API.md)

Configure native networking, limits, discovery, storage, sending, cryptography, and logging before opening sessions.

## Runtime Configuration

```kotlin
data class RuntimeConfig(
    val timeoutMs: Long = 30_000,
    val maxAttachmentBytes: Int = 25 * 1024 * 1024,
    val logLevel: String? = null,
    val dnsServers: List<String> = emptyList(),
    val localStorePath: String? = null,
    val localStoreBackend: LocalStoreBackend = LocalStoreBackend.Json,
    val tursoStore: TursoStoreConfig? = null,
    val cacheFetchedMessages: Boolean = true,
    val network: NetworkConfig? = null,
    val security: SecurityConfig? = null,
    val storage: StorageConfig? = null,
    val limits: LimitsConfig? = null,
    val discovery: DiscoveryConfig? = null,
    val fetch: FetchBehaviorConfig? = null,
    val sending: SendingConfig? = null,
    val cryptoDefaults: CryptoDefaultsConfig? = null,
    val logging: LoggingConfig? = null,
    val auth: AuthConfig? = null
)
```

The flat fields are kept for compatibility. New apps should prefer the nested
blocks because they group related behavior and can override the flat defaults.
When both forms specify the same setting, the nested block is authoritative.
Build one configuration at application startup and reuse it for direct clients,
stores, and `MailManager`.

`network.dnsServers` or the legacy `dnsServers` optionally overrides DNS
resolution for reqwest-backed HTTP calls (provider autoconfig, WKD/revocation
checks, Turso Cloud requests), Hickory-backed provider SRV/host probing, and
runtime mail-host policy checks. Reqwest-backed HTTP clients reject DNS answers
that contain restricted private/local addresses by default. This includes the
shared range `100.64.0.0/10` (carrier-grade NAT, Tailscale) and IPv4 addresses
embedded in IPv4-mapped or NAT64 IPv6 addresses. IMAP and SMTP
connects use the vetted resolved socket addresses directly while preserving the
original host for TLS SNI/certificate verification. JMAP session, API, blob,
and event-source HTTP clients use the same runtime filtering resolver through
the vendored `jmap-client` transport patch.
Values must be DNS server IP literals with optional ports, such as `"1.1.1.1"`
or `"[2606:4700:4700::1111]:5353"`.

Example with bounded requests and an exact enterprise host allowlist:

```kotlin
val config = RuntimeConfig(
    network = NetworkConfig(
        privateNetworkAllowlist = listOf("mail.internal.example"),
        allowedPorts = listOf(993, 587)
    ),
    limits = LimitsConfig(
        maxRequestBytes = 16L * 1024 * 1024,
        maxResponseBytes = 16L * 1024 * 1024,
        maxMessageBytes = 10L * 1024 * 1024
    )
)
```

Runtime blocks:

- `network`: custom DNS servers, HTTP proxy URL, HTTP user agent, request/connect timeouts, allowed IMAP/SMTP ports, exact private-target allowlist, private-target opt-in, IP-strategy placeholders.
- `security`: testing-only invalid certificate acceptance for reqwest-backed HTTP calls, exact private-target allowlist, custom DER trust anchors, allowed ports, TLS/SNI/pinning placeholders.
- `storage`: local store path/backend/Turso config, fetched-message cache toggle, raw/cache-size placeholders.
- `limits`: attachment size, message size, request/response size, fetch limit, attachment chunk size, local upsert/search/offline payload limits, offline/concurrency/session limits.
- `discovery`: enables/disables built-in presets, Thunderbird autoconfig, Thunderbird ISPDB, DNS SRV, and host probing; also controls discovery timeout and max autoconfig XML bytes.
- `fetch`: default mailbox/body options for empty fetch option objects, summary preview strategy, and bounded preview byte count.
- `sending`: SMTP auth mechanism allowlist, password/OAuth send policy, attachment path policy/root, total composed message limit.
- `cryptoDefaults`: default verification requirements and trust-policy defaults for TOFU, Autocrypt, WKD, OS CA import, revocation, network timeout, and cache TTL.
- `logging`: log level plus reserved payload/network tracing controls.
- `auth`: password/OAuth policy and OAuth refresh timeout placeholder.

Implemented enforcement currently includes custom DNS/proxy/user-agent/timeouts
for reqwest-backed HTTP calls, custom HTTP trust anchors, minimum HTTP TLS
version, testing-only invalid HTTP certificates, discovery source toggles and
limits, local store selection, cache fetched messages,
fetch/message/attachment/chunk/session/default-port/local-offline limits, restricted DNS
answer rejection for reqwest-backed HTTP, IMAP/SMTP private-target resolution
with pinned vetted socket-address connects, JMAP private target preflight plus
filtering-resolver enforcement for internal JMAP HTTP clients,
bounded default IMAP summary preview fetches, send attachment path policy, SMTP
auth mechanism allowlist, password/OAuth credential policy, composed message
limits, and crypto verification/trust-policy defaults. Certificate pinning, SNI
override, raw cache sizing, log
payload truncation, network trace, and OAuth refresh timeout are accepted and
validated where possible but are reserved until the relevant transport/storage
hooks expose full control.

`limits.maxRequestBytes` caps JNI string requests before Java string contents
are copied into Rust, then enforces the same cap again after string conversion
and before native dispatch. It defaults to 64 MiB, which leaves room for the
default 25 MiB attachment limit when attachment bytes are base64-encoded inside
JSON. Lower it for apps that accept request JSON from untrusted UI, IPC,
plugins, imports, or WebViews.
`limits.maxResponseBytes` caps successful native JSON envelopes before they are
returned to Kotlin continuations. `limits.maxMessageBytes` is also applied before
decoding JMAP `rawBase64` imports and before IMAP `fetchMessageBody` downloads
message content when the server reports `RFC822.SIZE`.

Local and offline APIs have additional semantic caps. `limits.maxLocalUpsertMessages`
defaults to 1000 messages per local upsert request. `limits.defaultLocalSearchLimit`
defaults to 100 results when a local search omits `limit`, and
`limits.maxLocalSearchLimit` defaults to 1000 even when callers request more.
`limits.maxOfflinePayloadBytes` defaults to 1 MiB for offline send/draft
`payloadJson`.

Message summary previews use bounded IMAP partial fetches by default:
`fetch.summaryPreviewStrategy = BOUNDED` and `fetch.summaryPreviewBytes = 16384`.
Set `summaryPreviewBytes` lower for untrusted or memory-constrained surfaces.
Use `HEADER_ONLY` to avoid preview body bytes entirely, or `FULL_BODY` only when
the app explicitly accepts fetching complete messages during summary listing.

By default, IMAP/SMTP connections are limited to ports `993`, `143`, `465`, and
`587`, and mail/JMAP host policy plus reqwest-backed HTTP resolution must not
target local, private, link-local, multicast, documentation, or unspecified
addresses. IMAP and SMTP use the vetted resolved socket addresses for the actual
TCP connect; JMAP uses the same restricted-address filtering resolver for its
internal HTTP clients. Enterprise/private mail servers or private HTTP endpoints
should be enabled with exact host/IP entries in
`network.privateNetworkAllowlist` or `security.privateNetworkAllowlist`, such as
`"mail.internal.example"` or `"10.0.0.10"`. Entries are exact hostnames or IP
literals only, with no schemes, ports, paths, or wildcards. The broader
`network.allowPrivateNetworkTargets` / `security.allowPrivateNetworkTargets`
switch remains available for trusted enterprise/test environments, but it
disables restricted-address filtering globally. Custom ports must be listed in
`network.allowedPorts` or `security.allowedPorts`.

`localStorePath` configures the legacy JSON local store. `localStoreBackend`
defaults to `Json`, so existing apps keep the same behavior unless they opt into
Turso. The JSON backend stores cached mail, mailbox state, offline operations,
and crypto trust metadata as plaintext JSON. Use it only for legacy or
development flows, keep paths under app-private storage such as
`context.filesDir` or `context.noBackupFilesDir`, and prefer
`LocalStoreBackend.TursoEncrypted` for persisted mail content.

For Android entrypoints that accept runtime configuration from less-trusted
layers, use `MailClient.initWithAppPrivateStore(config, context.filesDir,
context.noBackupFilesDir)` or call
`config.requireAppPrivateLocalStorePath(context.filesDir,
context.noBackupFilesDir)` before `MailClient.init`. The guard canonicalizes the
effective JSON `localStorePath` from either the flat config or `storage` block
and rejects paths outside the supplied app-private roots.

Supported backends:

```kotlin
enum class LocalStoreBackend {
    Json,
    TursoEncrypted,
    TursoCloudSync,
    TursoCloudRemote
}
```

Turso configuration:

```kotlin
data class TursoStoreConfig(
    val path: String? = null,
    val hexKey: String? = null,
    val cipher: String = "aegis256",
    val cloud: TursoCloudConfig? = null
)

data class TursoCloudConfig(
    val remoteUrl: String,
    val authToken: String,
    val remoteEncryptionKeyBase64: String? = null,
    val remoteEncryptionCipher: String = "aes256gcm",
    val bootstrapIfEmpty: Boolean = true
)
```

For direct config:

```kotlin
MailClient.init(
    RuntimeConfig(
        localStoreBackend = LocalStoreBackend.TursoEncrypted,
        tursoStore = TursoStoreConfig(
            path = File(context.filesDir, "mail.db").absolutePath,
            hexKey = hexKeyFromAndroidKeystore,
            cipher = "aegis256"
        )
    )
)
```

The app owns key generation and Android Keystore storage. `hexKey` must be a 64-character ASCII hex key.
Do not derive this key from an account password or persist it beside the
database. Losing the key makes the encrypted local database unreadable.
