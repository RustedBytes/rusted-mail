//! JMAP session, mailbox, query, email, and mutation models.

use super::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSessionResponse {
    pub session_id: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapOpenSessionResponse {
    pub session_id: i64,
    pub default_account_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapSessionInfo {
    pub session_id: i64,
    pub username: String,
    pub session_url: String,
    pub default_account_id: String,
    pub state: String,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    pub event_source_url: String,
    pub capabilities: Vec<String>,
    pub accounts: Vec<JmapAccountInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapAccountInfo {
    pub id: String,
    pub name: String,
    pub is_personal: bool,
    pub is_read_only: bool,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailboxQueryRequest {
    pub role: Option<String>,
    pub name: Option<String>,
    pub parent_id: Option<String>,
    pub is_subscribed: Option<bool>,
    #[serde(default)]
    pub sort_by_name: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailboxCreateRequest {
    pub name: String,
    pub parent_id: Option<String>,
    pub role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailbox {
    pub id: String,
    pub name: Option<String>,
    pub parent_id: Option<String>,
    pub role: Option<String>,
    pub sort_order: u32,
    pub total_emails: usize,
    pub unread_emails: usize,
    pub total_threads: usize,
    pub unread_threads: usize,
    pub is_subscribed: bool,
    pub rights: Option<JmapMailboxRights>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailboxRights {
    pub may_read_items: bool,
    pub may_add_items: bool,
    pub may_remove_items: bool,
    pub may_set_seen: bool,
    pub may_set_keywords: bool,
    pub may_create_child: bool,
    pub may_rename: bool,
    pub may_delete: bool,
    pub may_submit: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailQueryRequest {
    pub in_mailbox: Option<String>,
    pub text: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub has_keyword: Option<String>,
    pub not_keyword: Option<String>,
    pub has_attachment: Option<bool>,
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub min_size: Option<u32>,
    pub max_size: Option<u32>,
    #[serde(default)]
    pub sort: Vec<JmapEmailSort>,
}

/// Ordering and paging options, sent in the same JSON object as
/// [`JmapEmailQueryRequest`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailQueryOptions {
    /// Reverses every requested sort property.
    #[serde(default)]
    pub descending: bool,
    pub position: Option<i32>,
    pub limit: Option<usize>,
    #[serde(default)]
    pub calculate_total: bool,
}

/// Sort property for JMAP email queries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JmapEmailSort {
    ReceivedAt,
    SentAt,
    From,
    To,
    Subject,
    Size,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapQueryResult {
    pub account_id: String,
    pub query_state: String,
    pub can_calculate_changes: bool,
    pub position: i32,
    pub total: Option<usize>,
    pub limit: Option<usize>,
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmail {
    pub id: String,
    pub blob_id: Option<String>,
    pub thread_id: Option<String>,
    pub mailbox_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub size: usize,
    pub received_at: Option<i64>,
    pub sent_at: Option<i64>,
    pub message_id: Vec<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub from: Vec<JmapEmailAddress>,
    pub to: Vec<JmapEmailAddress>,
    pub cc: Vec<JmapEmailAddress>,
    pub bcc: Vec<JmapEmailAddress>,
    pub reply_to: Vec<JmapEmailAddress>,
    pub subject: Option<String>,
    pub preview: Option<String>,
    pub has_attachment: bool,
    pub text_body: Vec<JmapEmailBodyPart>,
    pub html_body: Vec<JmapEmailBodyPart>,
    pub attachments: Vec<JmapEmailBodyPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailAddress {
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailBodyPart {
    pub part_id: Option<String>,
    pub blob_id: Option<String>,
    pub size: usize,
    pub name: Option<String>,
    pub content_type: Option<String>,
    pub charset: Option<String>,
    pub disposition: Option<String>,
    pub content_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailImportRequest {
    pub raw_base64: String,
    #[serde(default)]
    pub mailbox_ids: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    pub received_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailSetMailboxesRequest {
    #[serde(default)]
    pub mailbox_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmailSetKeywordsRequest {
    #[serde(default)]
    pub keywords: Vec<String>,
}
