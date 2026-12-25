// Integration scenarios intentionally keep end-to-end assertions together,
// and the global-state guard serializes async tests by design.
#![allow(
    clippy::await_holding_lock,
    clippy::items_after_statements,
    clippy::too_many_lines
)]

use crate::app_logger::log_event_json;
use crate::crypto::classify_crypto_status_for_test;
use crate::error::{ErrorCode, MailJniError, is_reconnectable_imap_error, map_imap_error};
use crate::internal_imap as imap_rs;
use crate::local_store::{
    apply_crypto_revocation_policy, effective_crypto_verification_options, store_sync_checkpoint,
    store_sync_pull, store_sync_push,
};
use crate::mail::{
    SpecialFolderAction, attachment_chunk_from_raw, attachment_from_raw, attachment_source_message,
    body_from_raw, body_from_raw_with_options, build_message, build_smtp_transport,
    compose_draft_message, compose_outbound_message, ensure_attachment_size,
    ensure_send_attachment_limits, expand_uid_set_values, forward_to_send_request,
    mailbox_change_event, parse_flag, parse_mailbox_list, parse_mailbox_quota,
    parse_mailbox_status, parse_namespace, parse_search_query, parse_thread_response,
    reply_to_send_request, search_query_from_request, sort_criteria_from_request,
    special_folder_target, special_folders, summary_from_fetch, thread_algorithm_from_request,
    uid_set_difference, validate_sort_charset, validate_uid_set, xoauth2_initial_response,
};
#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
use crate::models::CryptoDecryptionOptions;
use crate::models::{
    AccountConfig, Attachment, BodyOptions, CopyResult, Credential, CryptoKeyFormat,
    CryptoKeyMaterial, CryptoPolicyStatus, CryptoProtocol, CryptoRevocationMode,
    CryptoSignatureStatus, CryptoSigner, CryptoTrustDecision, CryptoTrustDiscoveryMode,
    CryptoTrustSource, CryptoTrustStatus, CryptoVerificationOptions, FetchQuery, ForwardRequest,
    IdleRequest, ImapCapabilities, MailboxChangeKind, MessageCryptoStatus, OpenSessionResponse,
    OutboundCrypto, OutboundCryptoMode, ReplyRequest, RuntimeConfig, SearchRequest, SendRequest,
    ServerConfig, SortRequest, SummaryPreviewStrategy, SyncRequest, ThreadRequest, TlsMode,
    UidSetRequest, default_max_attachment_bytes, default_timeout_ms,
};
use crate::oauth_provider::refresh_oauth_access_token;
use crate::provider_presets::provider_preset;
use crate::request_limits::{max_response_bytes, set_max_response_bytes};
use crate::runtime::{
    RUNTIME, error_envelope, next_positive_id, normalize_filter, success_envelope,
};
use crate::session::{
    account_credential, account_delete, account_get, account_list, account_update_credential,
    account_upsert, archive_messages, capabilities, check_smtp_connection, close_session,
    copy_messages, create_mailbox, crypto_trust_anchors_import, crypto_trust_delete,
    crypto_trust_list, crypto_trust_policy_get, crypto_trust_policy_upsert, crypto_trust_upsert,
    delete_mailbox, delete_messages, discover_special_folders, expunge_mailbox, fetch_attachment,
    fetch_attachment_chunk, fetch_message_body, fetch_messages, flag_messages, list_mailboxes,
    list_subscribed_mailboxes, local_delete_message, local_get_mailbox_state, local_get_message,
    local_save_mailbox_state, local_search_messages, local_upsert_messages, mailbox_quota,
    mailbox_stats, mark_read, mark_spam, move_messages, move_to_trash, namespace,
    offline_enqueue_operation, offline_list_operations, offline_replay_queue, open_session,
    rename_mailbox, save_draft, search_messages, select_mailbox, send_and_save, send_mail,
    set_runtime_config, sorted_search_messages, subscribe_mailbox, summary_fetch_items,
    summary_fetch_items_with_config_for_test, sync_mailbox, thread_messages,
    wait_for_mailbox_changes,
};
use base64::Engine;
use imap_rs::client::{
    Capabilities, ClientError, Flag, RawClient, SearchKey, SearchQuery, Session, StoreAction, Tls,
    Unauthenticated,
};
use imap_rs::credentials::{OAuthToken, Password};
#[cfg(feature = "maik-integration")]
use lettre::transport::smtp::authentication::{Credentials as SmtpCredentials, Mechanism};
#[cfg(feature = "maik-integration")]
use lettre::transport::smtp::client::{Tls as SmtpTls, TlsParameters};
#[cfg(feature = "maik-integration")]
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor, address::Envelope};
#[cfg(feature = "maik-integration")]
use rcgen::{CertifiedKey, generate_simple_self_signed};
#[cfg(feature = "maik-integration")]
use rustls::{
    ServerConfig as RustlsServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde::Serialize;
use serde::ser::{Error as SerError, Serializer};
use serde_json::Map;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
#[cfg(feature = "maik-integration")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
#[cfg(feature = "maik-integration")]
use std::sync::{Arc, Mutex as StdMutex};
#[cfg(feature = "maik-integration")]
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
#[cfg(feature = "maik-integration")]
use tokio::net::TcpListener;
#[cfg(feature = "maik-integration")]
use tokio::net::TcpStream;
#[cfg(feature = "maik-integration")]
use tokio_rustls::TlsAcceptor;

include!("tests/runtime.rs");
include!("tests/storage.rs");
include!("tests/trust.rs");
include!("tests/configuration.rs");
include!("tests/transport.rs");
include!("tests/composition.rs");
include!("tests/smtp.rs");
include!("tests/mailbox.rs");
include!("tests/parsing.rs");
include!("tests/crypto_messages.rs");
include!("tests/attachments.rs");
include!("tests/contracts.rs");
#[cfg(feature = "stalwart-e2e")]
include!("tests/stalwart_e2e.rs");
