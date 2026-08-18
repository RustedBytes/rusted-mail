# rusted-mail

`rusted-mail` is a typed, asynchronous protocol and storage engine for mail
applications. It provides IMAP, SMTP, JMAP, provider discovery, local storage,
offline operations, and optional OpenPGP/S/MIME support without linking JNI or
an Android runtime.

## Quick start

```rust
use rusted_mail::{
    AccountConfig, Credentials, FetchOptions, MailEngine, Message,
    ServerConfig,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account = AccountConfig::builder("alice@example.com")
        .credentials(Credentials::password("application-password"))
        .imap(ServerConfig::tls("imap.example.com", 993))
        .smtp(ServerConfig::start_tls("smtp.example.com", 587))
        .build()?;

    let engine = MailEngine::new();
    let session = engine.connect_imap(account).await?;

    let _mailboxes = session.list_mailboxes().await?;
    let _messages = session
        .fetch(FetchOptions::new("1:*").mailbox("INBOX").limit(50))
        .await?;

    let message = Message::builder()
        .to("bob@example.com")
        .subject("Hello")
        .text("Sent with rusted-mail")
        .build()?;
    session.send(message).await?;
    session.close().await?;
    Ok(())
}
```

The API also exposes owned `JmapSession` handles, typed message actions,
attachment helpers, mailbox management, searches, and provider discovery.

## Features

- `turso-native-sync` enables Turso native synchronization.
- `crypto-openpgp` enables OpenPGP processing.
- `crypto-smime` enables S/MIME processing.

No optional feature is enabled by default.

## Runtime

The crate uses Tokio and integrates with `tracing`. Applications own the async
runtime; `rusted-mail` operations are ordinary async methods. Configure optional
engine defaults with `MailEngine::builder()`.

JNI and Android packaging live in the sibling `rusted-mail-jni` and
`rusted-mail-android` packages.
