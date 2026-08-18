# Kotlin API Guide

This guide documents the Android/Kotlin API exposed by `mail-jni`.

The library is split into three Android artifacts/modules:

- `:android`: core Kotlin API, JNI bindings, IMAP/SMTP/JMAP clients, manager contracts, and local/offline APIs.
- `:android-turso-store`: optional encrypted Turso-backed account and credential store for `MailManager`.
- `:android-turso-cloud`: optional Turso Cloud management API client backed by the native Rust HTTP client.

## Guides

- [Getting started](api/getting-started.md) — dependencies, initialization, and a complete encrypted-manager example.
- [Runtime configuration](api/runtime-configuration.md) — networking, security, storage, limits, discovery, fetch, sending, crypto, logging, and authentication settings.
- [Storage and offline operation](api/storage.md) — encrypted Turso storage, account credentials, local caching, and the offline queue.
- [Turso Cloud management](api/turso-cloud.md) — database, group, location, and token management.
- [IMAP and SMTP](api/imap-smtp.md) — sessions, provider discovery, mailboxes, fetching, searching, mutations, sending, and message cryptography.
- [JMAP](api/jmap.md) — JMAP sessions, mailboxes, email queries, mutations, and imports.
- [MailManager](api/manager.md) — the higher-level account-oriented API.
- [Logging, OAuth, and errors](api/integration.md) — application hooks and error handling.
- [Security](api/security.md) — storage, credentials, encryption keys, and synchronization guidance.

## Suggested reading order

Start with [Getting started](api/getting-started.md), then choose
[Runtime configuration](api/runtime-configuration.md) and the protocol guide
that matches your account. Applications managing multiple stored accounts
should continue with [Storage and offline operation](api/storage.md) and
[MailManager](api/manager.md).
