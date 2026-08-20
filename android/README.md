# rusted-mail Android library

This module packages the Kotlin coroutine API and the `rusted-mail-android`
crate's native `libmail_jni` shared
libraries into an AAR.

Expected native library layout:

```text
android/src/main/jniLibs/arm64-v8a/libmail_jni.so
android/src/main/jniLibs/armeabi-v7a/libmail_jni.so
android/src/main/jniLibs/x86_64/libmail_jni.so
```

Build the Rust library with the Android NDK for each ABI before publishing the
AAR. Android loads the library through `System.loadLibrary("mail_jni")`.

Prerequisites:

- Android SDK installed and exposed through `ANDROID_HOME`, or `sdk.dir` set in
  the root `local.properties`.
- Android NDK installed. `scripts/build-android.sh` looks in
  `ANDROID_NDK_HOME`, `NDK_HOME`, `ndk.dir` in `local.properties`, and the
  newest NDK under `$ANDROID_HOME/ndk`.
- `cargo-ndk` installed with `cargo install cargo-ndk`.

Build native libraries:

```bash
scripts/build-android.sh
```

Assemble the AAR:

```bash
gradle :android:assembleRelease
```

## Kotlin usage

Initialize the native runtime once before opening sessions:

```kotlin
MailClient.init(RuntimeConfig(logLevel = "debug"))
```

Runtime behavior can also be customized through nested config blocks such as
`network`, `limits`, `discovery`, `sending`, and `cryptoDefaults`. See
[`docs/api/runtime-configuration.md`](../docs/api/runtime-configuration.md).

For persisted mail content, prefer the encrypted Turso backend. The legacy JSON
local store writes cached mail, mailbox state, offline operations, and crypto
trust metadata as plaintext; use it only for legacy/development flows and keep
its path under app-private storage such as `context.filesDir` or
`context.noBackupFilesDir`. When a runtime config includes a JSON
`localStorePath`, initialize through
`MailClient.initWithAppPrivateStore(config, context.filesDir,
context.noBackupFilesDir)` or call
`config.requireAppPrivateLocalStorePath(...)` before `MailClient.init`.

Forward native operation logs into the app:

```kotlin
MailClient.setStructuredLogger { event ->
    Log.d("MailJni", "${event.level} ${event.message} ${event.fields}")
}
```

Use `setLogger` instead if the app wants the raw JSON event payload.

Discover IMAP/SMTP settings before asking the user to confirm account setup:

```kotlin
val discovery = MailClient.autodiscoverProvider("user@example.com")
```

Open a managed session with app-provided credentials:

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

For a retrieval-only POP3 account, open an independent session:

```kotlin
val pop3 = Pop3Client.open(
    Pop3Config(
        email = "user@example.com",
        credential = Credential.Password(appPassword),
        server = Pop3ServerConfig("pop.example.com")
    )
)

try {
    val messages = pop3.list()
    val first = messages.firstOrNull()?.let { pop3.retrieve(it.sequenceNumber) }
} finally {
    pop3.close()
}
```

`delete()` marks a message for deletion; the server commits those marks only
when `close()` successfully sends POP3 `QUIT`. `reset()` clears pending marks.
See [`docs/api/pop3.md`](../docs/api/pop3.md).

Watch mailbox changes as a cancellable `Flow`:

```kotlin
client.watchMailboxEvents(IdleRequest(mailbox = "INBOX")).collect { event ->
    // Refresh summaries, flags, or local cache state.
}
```

Stream large attachments in chunks instead of loading the full base64 payload at
once:

```kotlin
client.streamAttachmentChunks(
    uid = 42,
    index = 0,
    request = AttachmentChunkRequest(length = 256 * 1024)
).collect { chunk ->
    // Decode and append chunk.base64. Stop is automatic when chunk.eof is true.
}
```

For outbound attachments, pass either base64 content or an app-readable file
path. File paths are useful when the app has copied a `content://` URI into its
cache and wants to avoid embedding the whole payload in JSON:

```kotlin
val request = SendRequest(
    to = listOf("recipient@example.com"),
    subject = "Report",
    text = "Attached.",
    attachments = listOf(
        SendAttachment(
            filename = "report.pdf",
            contentType = "application/pdf",
            path = cachedReportFile.absolutePath
        )
    )
)

client.send(request)
```
