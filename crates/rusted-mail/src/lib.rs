//! Protocol and storage engine for the Rusted Mail stack.
//!
//! `rusted-mail` contains the platform-independent implementation shared by
//! the project's native integrations. It provides the protocol, persistence,
//! synchronization, provider-discovery, and message-processing machinery for
//! IMAP, SMTP, POP3, and JMAP mail clients. It does **not** link JNI or produce an
//! Android shared library.
//!
//! # Package structure
//!
//! The workspace separates responsibilities into three packages:
//!
//! - `rusted-mail` — this protocol and storage engine;
//! - `rusted-mail-jni` — Java Native Interface entry points and asynchronous
//!   callback handling;
//! - `rusted-mail-android` — the `libmail_jni.so` Android packaging layer.
//!
//! Applications integrating through Kotlin or Java should normally consume
//! `rusted-mail-android`. The engine's Rust API is deliberately kept separate
//! from Android lifecycle and ABI concerns.
//!
//! # Cargo features
//!
//! No optional integration is enabled by default.
//!
//! - `turso-native-sync` enables Turso's native synchronization support.
//! - `crypto-openpgp` enables `OpenPGP` message processing.
//! - `crypto-smime` enables S/MIME message processing.
//!
//! Cryptographic features add substantial dependency trees and should be
//! enabled only when the consuming application exposes the corresponding
//! functionality.
//!
//! # Quick start
//!
//! The typed API owns session handles and keeps the JNI-oriented JSON protocol
//! out of application code:
//!
//! ```no_run
//! use rusted_mail::{AccountConfig, Credentials, MailEngine, ServerConfig};
//!
//! # async fn example() -> Result<(), rusted_mail::Error> {
//! let account = AccountConfig::builder("alice@example.com")
//!     .credentials(Credentials::password("application-password"))
//!     .imap(ServerConfig::tls("imap.example.com", 993))
//!     .smtp(ServerConfig::start_tls("smtp.example.com", 587))
//!     .build()?;
//!
//! let engine = MailEngine::new();
//! let session = engine.connect_imap(account).await?;
//! for mailbox in session.list_mailboxes().await? {
//!     println!("{}", mailbox.name);
//! }
//! session.close().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Errors
//!
//! Operations return [`Error`]. [`Error::public`] converts an error into the serializable
//! [`MailError`] envelope, whose [`ErrorCode`] is stable across language
//! boundaries.

#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]
#![allow(dead_code)]

/// Typed, platform-independent API for mail applications.
pub mod api;
#[doc(hidden)]
pub mod app_logger;
mod crypto;
mod dns_config;
/// Stable error codes and error envelopes shared across integration layers.
pub mod error;
#[allow(dead_code)]
mod internal_imap;
#[allow(dead_code)]
mod internal_jmap_client;
#[doc(hidden)]
pub mod jmap;
mod local_store;
mod mail;
#[doc(hidden)]
pub mod models;
mod network_security;
#[doc(hidden)]
pub mod oauth_provider;
mod pop3;
#[doc(hidden)]
pub mod provider_autodiscovery;
#[doc(hidden)]
pub mod provider_presets;
#[doc(hidden)]
pub mod request_limits;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod session;
mod turso_cloud;

pub use api::{
    AccountConfig, AccountConfigBuilder, Attachment, BodyOptions, Credentials, FetchOptions,
    ImapSession, JmapAccountConfig, JmapAccountConfigBuilder, JmapEmail, JmapEmailQuery,
    JmapEmailSort, JmapMailbox, JmapSession, MailEngine, MailEngineBuilder, MailboxInfo,
    MailboxStats, Message, MessageBody, MessageBuilder, MessageSet, MessageSummary,
    Pop3AccountConfig, Pop3AccountConfigBuilder, Pop3Capabilities, Pop3MailboxStatus, Pop3Message,
    Pop3MessageInfo, Pop3ServerConfig, Pop3Session, Pop3TlsMode, ProviderDiscovery,
    ProviderDiscoverySource, SearchOptions, SendResult, ServerConfig, SpecialFolders, TlsMode,
};
#[doc(hidden)]
pub use error::MailJniError;
pub use error::{Error, ErrorCode, MailError};

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    pub(crate) fn global_state_test_guard() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
