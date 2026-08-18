//! Local cache, offline operation, account-store, and synchronization models.

use super::{Deserialize, MessageHeader, Serialize, default_mailbox};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalMessageUpsertRequest {
    pub account_id: String,
    pub messages: Vec<LocalMessageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalMessageRecord {
    pub account_id: String,
    pub mailbox: String,
    pub uid: u32,
    pub uid_validity: Option<u64>,
    pub mod_seq: Option<u64>,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub seen: bool,
    #[serde(default)]
    pub answered: bool,
    #[serde(default)]
    pub flagged: bool,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub draft: bool,
    pub size: Option<u32>,
    pub internal_date: Option<String>,
    pub subject: Option<String>,
    pub from: Option<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub reply_to: Vec<String>,
    pub message_id: Option<String>,
    #[serde(default)]
    pub headers: Vec<MessageHeader>,
    #[serde(default)]
    pub list_unsubscribe: Vec<String>,
    pub list_unsubscribe_post: Option<String>,
    pub date: Option<String>,
    pub preview: Option<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    #[serde(default)]
    pub attachment_count: usize,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSearchRequest {
    pub account_id: String,
    pub mailbox: Option<String>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub include_deleted: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalMailboxState {
    pub account_id: String,
    pub mailbox: String,
    pub uid_validity: Option<u64>,
    pub uid_next: Option<u64>,
    pub highest_mod_seq: Option<u64>,
    #[serde(default)]
    pub known_uid_set: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineOperationRequest {
    pub account_id: String,
    pub kind: OfflineOperationKind,
    #[serde(default = "default_mailbox")]
    pub mailbox: String,
    #[serde(default)]
    pub uid_set: Option<String>,
    #[serde(default)]
    pub target_mailbox: Option<String>,
    #[serde(default)]
    pub flag: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub expunge: bool,
    #[serde(default)]
    pub payload_json: Option<String>,
    #[serde(default)]
    pub base_uid_validity: Option<u64>,
    #[serde(default)]
    pub base_mod_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OfflineOperationKind {
    MarkRead,
    Flag,
    Move,
    Delete,
    SaveDraft,
    Send,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OfflineOperationStatus {
    Pending,
    Applied,
    Conflicted,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineOperation {
    pub id: i64,
    pub account_id: String,
    pub kind: OfflineOperationKind,
    pub mailbox: String,
    pub uid_set: Option<String>,
    pub target_mailbox: Option<String>,
    pub flag: Option<String>,
    pub enabled: Option<bool>,
    pub expunge: bool,
    pub payload_json: Option<String>,
    pub base_uid_validity: Option<u64>,
    pub base_mod_seq: Option<u64>,
    pub status: OfflineOperationStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineReplayResult {
    pub account_id: String,
    pub attempted: usize,
    pub applied: usize,
    pub conflicted: usize,
    pub failed: usize,
    pub remaining_pending: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStoreUpsertRequest {
    pub profile: StoredAccountProfile,
    pub credential: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccountProfile {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub protocol: serde_json::Value,
    #[serde(default)]
    pub local_store_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccountRecord {
    pub profile: StoredAccountProfile,
    pub credential: Option<serde_json::Value>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoreSyncStats {
    pub available: bool,
    pub pushed: Option<bool>,
    pub pulled: Option<bool>,
    pub checkpointed: Option<bool>,
    pub message: Option<String>,
}
