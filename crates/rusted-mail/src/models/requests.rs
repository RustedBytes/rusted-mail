//! Account, protocol, fetch, search, synchronization, and send requests.

use super::{
    Attachment, CryptoDecryptionOptions, CryptoVerificationOptions, Deserialize, HeaderEntry,
    MessagePriority, OutboundCrypto, Serialize, default_attachment_chunk_length,
    default_idle_max_events, default_idle_timeout_ms, default_include_preview, default_include_raw,
    default_limit, default_mailbox, default_sort_charset, default_sort_criteria,
    default_thread_algorithm, default_timeout_ms, default_tls_mode, default_uid_set, fmt,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountConfig {
    pub email: String,
    pub username: String,
    pub credential: Credential,
    pub imap: ServerConfig,
    pub smtp: Option<ServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_tls_mode")]
    pub tls: TlsMode,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TlsMode {
    Tls,
    StartTls,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Credential {
    Password {
        secret: String,
    },
    OAuth {
        #[serde(rename = "accessToken")]
        access_token: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapConfig {
    pub url: String,
    pub credential: Credential,
    pub username: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub accept_invalid_certs: bool,
    #[serde(default)]
    pub trusted_hosts: Vec<String>,
    #[serde(default)]
    pub default_account_id: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { .. } => formatter
                .debug_struct("Password")
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::OAuth { .. } => formatter
                .debug_struct("OAuth")
                .field("access_token", &"[REDACTED]")
                .finish(),
        }
    }
}

impl Credential {
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::OAuth { .. } => "oauth",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchQuery {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default = "default_uid_set")]
    pub uid_set: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_include_preview")]
    pub include_preview: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyOptions {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default)]
    pub mark_seen: bool,
    #[serde(default = "default_include_raw")]
    pub include_raw: bool,
    #[serde(default)]
    pub crypto_verification: Option<CryptoVerificationOptions>,
    #[serde(default)]
    pub crypto_decryption: Option<CryptoDecryptionOptions>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentChunkRequest {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default)]
    pub mark_seen: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_attachment_chunk_length")]
    pub length: usize,
    #[serde(default)]
    pub crypto_decryption: Option<CryptoDecryptionOptions>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRequest {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default)]
    pub query: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub text: Option<String>,
    pub seen: Option<bool>,
    pub flagged: Option<bool>,
    pub deleted: Option<bool>,
    pub answered: Option<bool>,
    pub since: Option<String>,
    pub before: Option<String>,
    pub on: Option<String>,
    pub sent_since: Option<String>,
    pub sent_before: Option<String>,
    pub sent_on: Option<String>,
    pub larger: Option<u32>,
    pub smaller: Option<u32>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub unkeywords: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SortRequest {
    #[serde(flatten)]
    pub search: SearchRequest,
    #[serde(default = "default_sort_criteria")]
    pub criteria: Vec<SortCriterion>,
    #[serde(default)]
    pub reverse: bool,
    #[serde(default = "default_sort_charset")]
    pub charset: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SortCriterion {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadRequest {
    #[serde(flatten)]
    pub search: SearchRequest,
    #[serde(default = "default_thread_algorithm")]
    pub algorithm: ThreadAlgorithm,
    #[serde(default = "default_sort_charset")]
    pub charset: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThreadAlgorithm {
    OrderedSubject,
    References,
    Refs,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRequest {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    pub known_uid_validity: Option<u64>,
    pub last_uid: Option<u32>,
    pub last_mod_seq: Option<u64>,
    #[serde(default)]
    pub known_uid_set: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UidSetRequest {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    pub uid_set: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdleRequest {
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default = "default_idle_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_idle_max_events")]
    pub max_events: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendRequest {
    pub from: Option<String>,
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    #[serde(default)]
    pub reply_to: Vec<String>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    pub priority: Option<MessagePriority>,
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub crypto: Option<OutboundCrypto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplyRequest {
    pub original_message_id: String,
    #[serde(default)]
    pub original_references: Vec<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    #[serde(default)]
    pub reply_to: Vec<String>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    pub message_id: Option<String>,
    pub priority: Option<MessagePriority>,
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub crypto: Option<OutboundCrypto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardRequest {
    pub original_subject: String,
    pub from: Option<String>,
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    #[serde(default)]
    pub reply_to: Vec<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    pub message_id: Option<String>,
    pub priority: Option<MessagePriority>,
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub crypto: Option<OutboundCrypto>,
}
