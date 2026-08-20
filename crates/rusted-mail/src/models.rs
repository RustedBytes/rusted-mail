// Wire DTOs represent independent protocol flags; replacing these booleans
// with state enums would change the serialized Android/JNI contract.
#![allow(clippy::struct_excessive_bools)]

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::internal_imap as imap_rs;
use imap_rs::client::Capabilities;

const DEFAULT_ALLOWED_MAIL_PORTS: &[u16] = &[993, 143, 995, 110, 465, 587];
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_SUMMARY_PREVIEW_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_LOCAL_UPSERT_MESSAGES: usize = 1_000;
const DEFAULT_LOCAL_SEARCH_LIMIT: usize = 100;
const DEFAULT_MAX_LOCAL_SEARCH_LIMIT: usize = 1_000;
const DEFAULT_MAX_OFFLINE_PAYLOAD_BYTES: usize = 1024 * 1024;

mod config;
mod crypto;
mod jmap;
mod requests;
mod results;
mod storage;

pub use config::*;
pub use crypto::*;
pub use jmap::*;
pub use requests::*;
pub use results::*;
pub use storage::*;

#[must_use]
pub fn default_timeout_ms() -> u64 {
    30_000
}

#[must_use]
pub fn default_max_attachment_bytes() -> usize {
    25 * 1024 * 1024
}

fn default_cache_fetched_messages() -> bool {
    true
}

fn default_discovery_source_enabled() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_turso_cipher() -> String {
    "aegis256".to_string()
}

fn default_turso_remote_cipher() -> String {
    "aes256gcm".to_string()
}

fn default_tls_mode() -> TlsMode {
    TlsMode::Tls
}

fn default_mailbox() -> String {
    "INBOX".to_string()
}

fn default_uid_set() -> String {
    "1:*".to_string()
}

fn default_limit() -> usize {
    50
}

fn default_include_preview() -> bool {
    true
}

fn default_include_raw() -> bool {
    true
}

fn default_attachment_chunk_length() -> usize {
    256 * 1024
}

fn default_sort_criteria() -> Vec<SortCriterion> {
    vec![SortCriterion::Date]
}

fn default_sort_charset() -> String {
    "UTF-8".to_string()
}

fn default_thread_algorithm() -> ThreadAlgorithm {
    ThreadAlgorithm::References
}

fn default_idle_timeout_ms() -> u64 {
    60_000
}

fn default_idle_max_events() -> usize {
    20
}
