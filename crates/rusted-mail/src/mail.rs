use std::fs::{File, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::internal_imap as imap_rs;
use base64::Engine as _;
use imap_rs::client::{Flag, SearchKey, SearchQuery};
use lettre::address::Envelope;
use lettre::message::{
    Attachment as LettreAttachment, Body, Mailbox, Message, MessageBuilder, MultiPart, SinglePart,
    header::{ContentTransferEncoding, ContentType, HeaderName, HeaderValue},
};
use lettre::transport::smtp::{
    authentication::{Credentials as SmtpCredentials, Mechanism},
    client::{AsyncSmtpConnection, Certificate as SmtpCertificate, TlsParameters},
    commands::{Data, Mail, Rcpt},
    extension::{ClientId, Extension, MailBodyParameter, MailParameter},
    response::Response as SmtpResponse,
};
#[cfg(test)]
use lettre::{AsyncSmtpTransport, Tokio1Executor};
use mail_parser::{Message as ParsedMessage, MessageParser, MimeHeaders, PartType};
use tracing::{debug, warn};

use crate::crypto::{
    decrypt_raw_message_crypto, inspect_message_crypto, inspect_raw_message_crypto,
    protect_outbound,
};
use crate::error::MailJniError;
use crate::models::{
    AccountConfig, Attachment as MailAttachment, AttachmentChunk, AttachmentData, AttachmentInfo,
    BodyOptions, Credential, CryptoDecryptionOptions, ForwardRequest, HeaderEntry, ImapNamespace,
    MailboxChangeEvent, MailboxChangeKind, MailboxInfo, MailboxQuota, MailboxStats, MessageBody,
    MessageCryptoStatus, MessageHeader, MessagePriority, MessageSummary, MessageThread,
    NamespaceEntry, QuotaResource, ReplyRequest, SearchRequest, SendRequest, ServerConfig,
    SmtpAuthMechanism, SortCriterion, SortRequest, SpecialFolders, SpecialUse, ThreadAlgorithm,
    ThreadRequest, TlsMode,
};

#[derive(Debug, Clone, Copy)]
pub(crate) enum SpecialFolderAction {
    Archive,
    Drafts,
    Sent,
    Spam,
    Trash,
}

#[derive(Debug, Clone)]
pub(crate) struct ComposedOutboundMessage {
    pub(crate) envelope: Envelope,
    pub(crate) raw: Vec<u8>,
    pub(crate) crypto: MessageCryptoStatus,
}

#[derive(Debug, Clone)]
pub(crate) struct SendAndSaveComposition {
    pub(crate) composed: ComposedOutboundMessage,
    pub(crate) append_raw: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum SmtpSendError {
    /// The operation failed for a reason that new credentials cannot fix.
    Other(MailJniError),
    /// Authentication failed before any message was submitted, so retrying
    /// with a refreshed credential cannot deliver a duplicate.
    Auth(lettre::transport::smtp::Error),
    Smtp(lettre::transport::smtp::Error),
}

impl From<lettre::transport::smtp::Error> for SmtpSendError {
    fn from(error: lettre::transport::smtp::Error) -> Self {
        Self::Smtp(error)
    }
}

type SearchKeyFactory = fn(String) -> SearchKey;
type OptionalSearchField<'a> = (&'a Option<String>, SearchKeyFactory);

mod mailbox;
mod message;
mod outbound;
mod search;
mod smtp_starttls;

pub(crate) use mailbox::*;
use message::attachment_content_bytes;
pub(crate) use message::*;
pub(crate) use outbound::*;
pub(crate) use search::*;
