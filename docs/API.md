# Kotlin API Guide

This guide documents the coroutine-based Android/Kotlin API exposed by
`mail-jni`. It covers the checked-in source API; the project is pre-1.0, so pin
the library version and review release notes when upgrading.

The library is split into three Android modules:

- `:android`: core Kotlin API, JNI bindings, IMAP/SMTP/POP3/JMAP clients, manager contracts, and local/offline APIs.
- `:android-turso-store`: optional encrypted Turso-backed account and credential store for `MailManager`.
- `:android-turso-cloud`: optional Turso Cloud management API client backed by the native Rust HTTP client.

All three modules require Android API 23 or newer. The core AAR must package
`libmail_jni.so` for every ABI enabled by the consuming application.

## Guides

- [Getting started](api/getting-started.md) — dependencies, initialization, and a complete encrypted-manager example.
- [Runtime configuration](api/runtime-configuration.md) — networking, security, storage, limits, discovery, fetch, sending, crypto, logging, and authentication settings.
- [Storage and offline operation](api/storage.md) — encrypted Turso storage, account credentials, local caching, and the offline queue.
- [Turso Cloud management](api/turso-cloud.md) — database, group, location, and token management.
- [IMAP and SMTP](api/imap-smtp.md) — sessions, provider discovery, mailboxes, fetching, searching, mutations, sending, and message cryptography.
- [JMAP](api/jmap.md) — JMAP sessions, mailboxes, email queries, mutations, and imports.
- [POP3](api/pop3.md) — retrieval-only sessions, LIST/UIDL, parsed/raw retrieval, and deletion semantics.
- [MailManager](api/manager.md) — the higher-level account-oriented API.
- [Logging, OAuth, and errors](api/integration.md) — application hooks and error handling.
- [Security](api/security.md) — storage, credentials, encryption keys, and synchronization guidance.

## Suggested reading order

Start with [Getting started](api/getting-started.md), then choose
[Runtime configuration](api/runtime-configuration.md) and the protocol guide
that matches your account. Applications managing multiple stored accounts
should continue with [Storage and offline operation](api/storage.md) and
[MailManager](api/manager.md).

## Lifecycle at a glance

1. Call `MailClient.init(...)` once, or let `MailManager.initialize()` do it.
2. Open one `MailClient`, `Pop3Client`, or `JmapClient` per active protocol session.
3. Close clients when their account or owning component is no longer active.

Mail and store operations that can block are suspending functions; watch and
observation APIs return cold Kotlin `Flow` values. Collect flows from a
lifecycle-aware coroutine scope and cancel collection when the owner stops.
