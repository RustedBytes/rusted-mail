//! Internalized IMAP client and TLS adapter.
//!
//! These modules contain the patched implementations previously supplied via
//! Cargo path patches. Keeping them in this crate makes the crates.io package
//! self-contained while the protocol parser remains a normal registry
//! dependency.

// Capability DTOs and command modules intentionally mirror the IMAP protocol
// and the internalized client's established public shape.
#![allow(
    clippy::match_same_arms,
    clippy::module_inception,
    clippy::ref_option,
    clippy::struct_excessive_bools
)]

pub(crate) mod client;
pub(crate) mod tls;

pub(crate) mod credentials {
    pub(crate) use super::client::credentials::{OAuthToken, Password};
}
