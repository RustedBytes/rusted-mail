//! Typed, platform-independent API for mail applications.
//!
//! Start with [`MailEngine`], create an [`AccountConfig`] with its builder,
//! and connect to obtain an [`ImapSession`], [`Pop3Session`], or [`JmapSession`]. Session methods
//! accept Rust request types and return typed results; JSON serialization and
//! native session handles remain private implementation details.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::error::Error;

mod account;
mod engine;
mod message;
mod pop3;
mod requests;
mod sessions;

pub use account::*;
pub use engine::*;
pub use message::*;
pub use pop3::*;
pub use requests::*;
pub use sessions::*;

/// Common result models returned by the typed API.
pub mod types {
    #[doc(inline)]
    pub use crate::models::{
        AttachmentData, AttachmentInfo, CopyResult, CryptoPolicyStatus, CryptoProtocol,
        CryptoSignatureStatus, CryptoTrustStatus, ImapCapabilities, JmapAccountInfo, JmapEmail,
        JmapEmailAddress, JmapEmailBodyPart, JmapMailbox, JmapMailboxRights, JmapQueryResult,
        JmapSessionInfo, MailboxInfo, MailboxStats, MailboxStatus, MessageBody,
        MessageCryptoStatus, MessageHeader, MessageSummary, SendAndSaveResult, SendResult,
        SpecialFolders, SpecialUse,
    };
}

pub use types::{
    AttachmentData, CopyResult, ImapCapabilities, JmapEmail, JmapMailbox, JmapQueryResult,
    JmapSessionInfo, MailboxInfo, MailboxStats, MailboxStatus, MessageBody, MessageSummary,
    SendAndSaveResult, SendResult, SpecialFolders,
};

fn to_json(value: &impl Serialize) -> Result<String, Error> {
    serde_json::to_string(value)
        .map_err(|error| Error::Internal(format!("failed to encode request: {error}")))
}

fn duration_ms(duration: Duration) -> Result<u64, Error> {
    if duration.is_zero() {
        return Err(invalid("duration must be greater than zero"));
    }
    let millis =
        u64::try_from(duration.as_millis()).map_err(|_| invalid("duration is too large"))?;
    if millis == 0 {
        return Err(invalid("duration must be at least one millisecond"));
    }
    Ok(millis)
}

fn validate_server(server: &ServerConfig) -> Result<(), Error> {
    require_text("server host", server.host())?;
    if server.port() == 0 {
        return Err(invalid("server port must be greater than zero"));
    }
    Ok(())
}

fn discovered_server(server: crate::models::ServerConfig) -> ServerConfig {
    ServerConfig {
        host: server.host,
        port: server.port,
        tls: match server.tls {
            crate::models::TlsMode::Tls => TlsMode::Tls,
            crate::models::TlsMode::StartTls => TlsMode::StartTls,
        },
        timeout_ms: server.timeout_ms,
    }
}

fn require_text(name: &str, value: &str) -> Result<(), Error> {
    if value.trim().is_empty() {
        Err(invalid(format!("{name} must not be empty")))
    } else {
        Ok(())
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidRequest(message.into())
}

#[cfg(test)]
mod tests;
