//! Error types exposed by the engine.
//!
//! Native implementations retain detailed [`Error`] variants while
//! external callers receive a serializable [`MailError`] with a stable
//! [`ErrorCode`]. This keeps protocol-specific implementation details out of
//! the cross-language error contract.

use crate::internal_imap as imap_rs;
use imap_rs::client::ClientError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable, machine-readable category for a mail operation failure.
///
/// Variant names serialize as `SCREAMING_SNAKE_CASE`, making the values safe
/// to match in Kotlin, Java, or another API consumer without parsing the human
/// readable message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ErrorCode {
    /// A connection, transport, DNS, or timeout failure.
    Network,
    /// A TLS negotiation or certificate-validation failure.
    Tls,
    /// Credentials were rejected or authentication otherwise failed.
    Auth,
    /// The requested authentication mechanism is unavailable.
    UnsupportedAuth,
    /// Encryption, signing, verification, or key processing failed.
    Crypto,
    /// The request was malformed or violated an API precondition.
    InvalidRequest,
    /// The requested session or resource does not exist.
    NotFound,
    /// The caller cancelled the operation.
    Cancelled,
    /// The remote mail server rejected or could not complete the operation.
    Server,
    /// An unexpected local failure occurred.
    Internal,
}

/// Serializable error returned across the native integration boundary.
///
/// The structure serializes with `camelCase` field names. Consumers should
/// branch on [`code`](Self::code) and treat [`message`](Self::message) as a
/// diagnostic intended for logs or user-facing error detail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MailError {
    /// Stable category suitable for programmatic error handling.
    pub code: ErrorCode,
    /// Human-readable description of the failure.
    pub message: String,
}

/// Error returned by Rusted Mail operations.
///
/// Convert this type with [`public`](Self::public) before serializing it for an
/// external caller. Its [`std::fmt::Display`] implementation includes a short
/// category prefix and the underlying diagnostic where applicable.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The caller supplied an invalid request.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// A requested session or resource was not found.
    #[error("session not found")]
    NotFound,
    /// The operation was cancelled before completion.
    #[error("operation cancelled")]
    Cancelled,
    /// The server or build does not support the requested authentication path.
    #[error("authentication is not supported by this server or crate path: {0}")]
    UnsupportedAuth(String),
    /// Authentication failed.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// A network or transport operation failed.
    #[error("network error: {0}")]
    Network(String),
    /// A remote server rejected or failed an operation.
    #[error("server error: {0}")]
    Server(String),
    /// An unexpected local failure occurred.
    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Returns the stable category corresponding to this detailed error.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidRequest(_) => ErrorCode::InvalidRequest,
            Self::NotFound => ErrorCode::NotFound,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::UnsupportedAuth(_) => ErrorCode::UnsupportedAuth,
            Self::Auth(_) => ErrorCode::Auth,
            Self::Crypto(_) => ErrorCode::Crypto,
            Self::Network(_) => ErrorCode::Network,
            Self::Server(_) => ErrorCode::Server,
            Self::Internal(_) => ErrorCode::Internal,
        }
    }

    /// Converts the detailed error into its serializable public representation.
    ///
    /// The returned message is the error's [`std::fmt::Display`] output.
    #[must_use]
    pub fn public(self) -> MailError {
        MailError {
            code: self.code(),
            message: self.to_string(),
        }
    }
}

/// Legacy name used by the JNI compatibility layer.
///
/// New Rust integrations should use [`Error`].
#[doc(hidden)]
pub type MailJniError = Error;

#[doc(hidden)]
#[must_use]
#[allow(clippy::needless_pass_by_value)] // Used directly as a Result::map_err callback.
pub fn map_imap_error(error: ClientError) -> MailJniError {
    if is_reconnectable_imap_error(&error) {
        return MailJniError::Network(error.to_string());
    }

    if matches!(error, ClientError::UnsupportedCapability(_)) {
        return MailJniError::UnsupportedAuth(error.to_string());
    }

    let message = error.to_string();
    if message.to_ascii_lowercase().contains("auth")
        || message.to_ascii_lowercase().contains("login")
    {
        MailJniError::Auth(message)
    } else if message.to_ascii_lowercase().contains("unsupported") {
        MailJniError::UnsupportedAuth(message)
    } else if message.to_ascii_lowercase().contains("timeout") {
        MailJniError::Network(message)
    } else {
        MailJniError::Server(message)
    }
}

#[doc(hidden)]
#[must_use]
pub fn is_reconnectable_imap_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Timeout | ClientError::ConnectionClosed | ClientError::Io(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_error_maps_each_variant_to_stable_code_and_message() {
        let cases = vec![
            (
                MailJniError::InvalidRequest("bad".to_string()),
                ErrorCode::InvalidRequest,
            ),
            (MailJniError::NotFound, ErrorCode::NotFound),
            (MailJniError::Cancelled, ErrorCode::Cancelled),
            (
                MailJniError::UnsupportedAuth("xoauth2".to_string()),
                ErrorCode::UnsupportedAuth,
            ),
            (MailJniError::Auth("denied".to_string()), ErrorCode::Auth),
            (
                MailJniError::Crypto("bad signature".to_string()),
                ErrorCode::Crypto,
            ),
            (
                MailJniError::Network("offline".to_string()),
                ErrorCode::Network,
            ),
            (MailJniError::Server("boom".to_string()), ErrorCode::Server),
            (
                MailJniError::Internal("broken".to_string()),
                ErrorCode::Internal,
            ),
        ];

        for (error, code) in cases {
            let message = error.to_string();
            let public = error.public();
            assert_eq!(public.code, code);
            assert_eq!(public.message, message);
        }
    }

    #[test]
    fn imap_error_mapping_covers_auth_network_and_server_fallbacks() {
        assert!(matches!(
            map_imap_error(ClientError::CommandFailed(
                "AUTHENTICATE failed".to_string()
            )),
            MailJniError::Auth(_)
        ));
        assert!(matches!(
            map_imap_error(ClientError::Timeout),
            MailJniError::Network(_)
        ));
        assert!(matches!(
            map_imap_error(ClientError::UnsupportedCapability("IDLE")),
            MailJniError::UnsupportedAuth(_)
        ));
        assert!(matches!(
            map_imap_error(ClientError::CommandFailed("NO mailbox missing".to_string())),
            MailJniError::Server(_)
        ));
    }
}
