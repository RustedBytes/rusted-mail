//! Protocol discovery, IMAP, message, attachment, and send result models.

use super::{Capabilities, Deserialize, MessageCryptoStatus, Serialize, ServerConfig};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageThread {
    pub uid: u32,
    pub children: Vec<MessageThread>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncResult {
    pub mailbox: String,
    pub uid_validity: Option<u64>,
    pub uid_next: Option<u64>,
    pub highest_mod_seq: Option<u64>,
    pub requires_full_resync: bool,
    pub new_uids: Vec<u32>,
    pub changed_uids: Vec<u32>,
    pub vanished_uids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderPreset {
    pub provider: String,
    pub domains: Vec<String>,
    pub imap: ServerConfig,
    pub smtp: ServerConfig,
    pub auth_notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProviderDiscoverySource {
    BuiltInPreset,
    ThunderbirdAutoconfig,
    ThunderbirdIspdb,
    DnsSrv,
    HostProbe,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderDiscovery {
    pub provider: String,
    pub domains: Vec<String>,
    pub imap: ServerConfig,
    pub smtp: ServerConfig,
    pub auth_notes: String,
    pub source: ProviderDiscoverySource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImapCapabilities {
    pub imap4rev1: bool,
    pub imap4rev2: bool,
    pub starttls: bool,
    pub login_disabled: bool,
    pub idle: bool,
    pub namespace: bool,
    pub quota: bool,
    pub sort: bool,
    pub thread: bool,
    pub unselect: bool,
    pub condstore: bool,
    pub qresync: bool,
    pub move_ext: bool,
    pub uidplus: bool,
    pub literal_plus: bool,
    pub literal_minus: bool,
    pub enable: bool,
    pub compress_deflate: bool,
    pub auth_plain: bool,
    pub auth_login: bool,
    pub auth_xoauth2: bool,
    pub auth_oauthbearer: bool,
}

impl From<&Capabilities> for ImapCapabilities {
    fn from(capabilities: &Capabilities) -> Self {
        Self {
            imap4rev1: capabilities.imap4rev1,
            imap4rev2: capabilities.imap4rev2,
            starttls: capabilities.starttls,
            login_disabled: capabilities.login_disabled,
            idle: capabilities.idle,
            namespace: capabilities.namespace,
            quota: capabilities.quota,
            sort: capabilities.sort,
            thread: capabilities.thread,
            unselect: capabilities.unselect,
            condstore: capabilities.condstore,
            qresync: capabilities.qresync,
            move_ext: capabilities.move_ext,
            uidplus: capabilities.uidplus,
            literal_plus: capabilities.literal_plus,
            literal_minus: capabilities.literal_minus,
            enable: capabilities.enable,
            compress_deflate: capabilities.compress_deflate,
            auth_plain: capabilities.auth_plain,
            auth_login: capabilities.auth_login,
            auth_xoauth2: capabilities.auth_xoauth2,
            auth_oauthbearer: capabilities.auth_oauthbearer,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MailboxInfo {
    pub name: String,
    pub raw: String,
    pub delimiter: Option<String>,
    pub attributes: Vec<String>,
    pub special_use: Option<SpecialUse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SpecialFolders {
    pub inbox: Option<String>,
    pub sent: Option<String>,
    pub drafts: Option<String>,
    pub trash: Option<String>,
    pub archive: Option<String>,
    pub junk: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpecialUse {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Archive,
    Junk,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MailboxStatus {
    pub mailbox: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MailboxStats {
    pub mailbox: String,
    pub messages: Option<u64>,
    pub recent: Option<u64>,
    pub uid_next: Option<u64>,
    pub uid_validity: Option<u64>,
    pub unseen: Option<u64>,
    pub highest_mod_seq: Option<u64>,
    pub raw: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MailboxQuota {
    pub mailbox: String,
    pub roots: Vec<String>,
    pub resources: Vec<QuotaResource>,
    pub raw: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaResource {
    pub root: String,
    pub name: String,
    pub usage: u64,
    pub limit: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImapNamespace {
    pub personal: Vec<NamespaceEntry>,
    pub other_users: Vec<NamespaceEntry>,
    pub shared: Vec<NamespaceEntry>,
    pub raw: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceEntry {
    pub prefix: String,
    pub delimiter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageSummary {
    pub seq: u32,
    pub uid: Option<u32>,
    pub flags: Vec<String>,
    pub seen: bool,
    pub answered: bool,
    pub flagged: bool,
    pub deleted: bool,
    pub draft: bool,
    pub size: Option<u32>,
    pub internal_date: Option<String>,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub reply_to: Vec<String>,
    pub message_id: Option<String>,
    pub headers: Vec<MessageHeader>,
    pub list_unsubscribe: Vec<String>,
    pub list_unsubscribe_post: Option<String>,
    pub date: Option<String>,
    pub preview: Option<String>,
    pub attachment_count: usize,
    pub crypto: MessageCryptoStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageBody {
    pub uid: u32,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub reply_to: Vec<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub headers: Vec<MessageHeader>,
    pub list_unsubscribe: Vec<String>,
    pub list_unsubscribe_post: Option<String>,
    pub date: Option<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    pub text_parts: Vec<String>,
    pub html_parts: Vec<String>,
    pub attachments: Vec<AttachmentInfo>,
    pub crypto: MessageCryptoStatus,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentInfo {
    pub index: usize,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub content_id: Option<String>,
    pub size: usize,
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentData {
    pub uid: u32,
    pub index: usize,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub content_id: Option<String>,
    pub size: usize,
    pub inline: bool,
    pub base64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentChunk {
    pub uid: u32,
    pub index: usize,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub content_id: Option<String>,
    pub size: usize,
    pub inline: bool,
    pub offset: usize,
    pub length: usize,
    pub eof: bool,
    pub base64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxChanges {
    pub mailbox: String,
    pub timed_out: bool,
    pub events: Vec<MailboxChangeEvent>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxChangeEvent {
    pub kind: MailboxChangeKind,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CopyResult {
    pub target_mailbox: String,
    pub copied: bool,
    pub response: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MailboxChangeKind {
    Exists,
    Expunge,
    Fetch,
    Recent,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SendResult {
    pub accepted: bool,
    pub response: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SendAndSaveResult {
    pub accepted: bool,
    pub smtp_response: String,
    pub sent_mailbox: String,
    pub appended: bool,
    pub append_response: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDraftResult {
    pub mailbox: String,
    pub appended: bool,
    pub response: String,
}
