use std::collections::{BTreeSet, HashMap};
#[cfg(target_os = "android")]
use std::ffi::CString;
use std::net::SocketAddr;
#[cfg(target_os = "android")]
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::internal_imap as imap_rs;
use base64::Engine as _;
use imap_rs::client::{
    Authenticated, ClientError, Selected, Session, StoreAction, Tls, Unauthenticated,
    session::FetchResult,
};
use imap_rs::credentials::{OAuthToken, Password};
use imap_rs::tls::{
    handshake_with_connector, starttls_with_connector, tls_connector_with_additional_roots,
};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::crypto::inspect_raw_message_crypto;
use crate::dns_config::validate_dns_servers;
use crate::error::{MailJniError, map_imap_error};
use crate::local_store::{
    apply_crypto_revocation_policy, bootstrap_crypto_trust_candidates, cache_body, cache_summaries,
    configure_local_store, delete_account_record, delete_crypto_trust_record, delete_local_message,
    effective_crypto_verification_options, enqueue_offline_operation, get_account_credential,
    get_account_record, get_crypto_trust_policy, get_local_mailbox_state, get_local_message,
    import_crypto_trust_anchors, list_account_records, list_crypto_trust_records,
    list_offline_operations, mark_operation_applied, mark_operation_conflicted,
    mark_operation_failed, pending_operation_count, pending_operations, save_local_mailbox_state,
    save_local_mailbox_state_json, search_local_messages, store_sync_checkpoint, store_sync_pull,
    store_sync_push, update_account_credential, upsert_account_record, upsert_crypto_trust_policy,
    upsert_crypto_trust_record, upsert_local_messages,
};
use crate::mail::{
    ComposedOutboundMessage, MAX_EXPANDED_UID_SET_VALUES, SmtpSendError, SpecialFolderAction,
    attachment_chunk_from_raw, attachment_from_raw, attachment_source_message,
    body_from_raw_with_options, check_smtp_over_vetted_addrs, compact_uid_set,
    compose_draft_message, compose_outbound_message, compose_send_and_save_message,
    ensure_attachment_size, ensure_send_attachment_limits, forward_to_send_request,
    mailbox_change_event, parse_flag, parse_mailbox_list, parse_mailbox_quota,
    parse_mailbox_status, parse_namespace, parse_thread_response, reply_to_send_request,
    search_query_from_request, send_smtp_over_vetted_addrs, sender_policy_identities,
    sort_criteria_from_request, special_folder_target, special_folders, summary_from_fetch,
    thread_algorithm_from_request, uid_set_difference, validate_flag, validate_uid_set,
    xoauth2_initial_response,
};
use crate::models::{
    AccountConfig, AttachmentChunk, AttachmentChunkRequest, AttachmentData, BodyOptions,
    CopyResult, Credential, CryptoTrustPolicy, CryptoTrustRecord, CryptoVerificationOptions,
    FetchQuery, ForwardRequest, IdleRequest, ImapCapabilities, ImapNamespace, LocalMailboxState,
    LocalMessageRecord, MailboxChanges, MailboxInfo, MailboxQuota, MailboxStats, MailboxStatus,
    MessageBody, MessageSummary, MessageThread, OfflineOperation, OfflineOperationKind,
    OfflineOperationStatus, OfflineReplayResult, OpenSessionResponse, ReplyRequest, RuntimeConfig,
    SaveDraftResult, SearchRequest, SendAndSaveResult, SendRequest, SendResult, ServerConfig,
    SortRequest, SpecialFolders, StoreSyncStats, StoredAccountRecord, SummaryPreviewStrategy,
    SyncRequest, SyncResult, ThreadRequest, TlsMode, UidSetRequest,
};
use crate::network_security::{
    resolve_runtime_host_socket_addrs, validate_private_network_allowlist,
    validate_runtime_host_target,
};
use crate::oauth_provider::refresh_oauth_access_token;
use crate::request_limits::{set_max_request_bytes, set_max_response_bytes};
use crate::runtime::{init_tracing, next_random_positive_id};
use crate::turso_cloud::turso_cloud_request as execute_turso_cloud_request;

type AuthSession = Session<Authenticated, Tls>;
type SelectedSession = Session<Selected, Tls>;

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
}

#[cfg(target_os = "android")]
fn android_debug_log(message: &str) {
    let Ok(tag) = CString::new("mail_jni_native") else {
        return;
    };
    let Ok(fmt) = CString::new("%s") else {
        return;
    };
    let Ok(message) = CString::new(message) else {
        return;
    };
    // SAFETY: all three pointers come from live `CString` values, the format is the
    // fixed `%s` literal, and Android's logging API only reads them during this call.
    unsafe {
        __android_log_print(4, tag.as_ptr(), fmt.as_ptr(), message.as_ptr());
    }
}

#[cfg(not(target_os = "android"))]
fn android_debug_log(_message: &str) {}

static SESSIONS: std::sync::LazyLock<RwLock<HashMap<i64, Arc<Mutex<MailSession>>>>> =
    std::sync::LazyLock::new(|| RwLock::new(HashMap::new()));
static NEXT_SESSION_ID: AtomicI64 = AtomicI64::new(1);

enum ImapState {
    Authenticated(AuthSession),
    Selected {
        mailbox: String,
        read_only: bool,
        session: SelectedSession,
    },
    Disconnected,
}

impl ImapState {
    /// Whether the connection is gone, or unusable after a failed or
    /// cancelled command, so that a new one has to be opened.
    fn needs_reconnect(&self) -> bool {
        match self {
            Self::Authenticated(session) => session.is_broken(),
            Self::Selected { session, .. } => session.is_broken(),
            Self::Disconnected => true,
        }
    }
}

struct MailSession {
    account: AccountConfig,
    imap: ImapState,
    qresync_enabled: bool,
}

mod actions;
mod config;
mod connection;
mod fetch;
mod outbound;
mod policy;
mod search;
mod storage;
mod sync;

use actions::resolve_special_folder;
pub use actions::*;
pub(crate) use config::decode_custom_trust_anchors;
pub use config::{runtime_config, set_runtime_config};
use connection::connect_imap;
pub use fetch::*;
#[cfg(test)]
use fetch::{body_fetch_items, ensure_fetch_body_size_allowed_locked};
pub use outbound::*;
use policy::{ensure_message_size, prepare_send_request_runtime_policy};
pub use search::*;
pub use storage::*;
pub use sync::*;
#[cfg(test)]
use sync::{
    SyncMailboxAttempt, classify_qresync_fetch_uids, parse_qresync_frames, sync_mailbox_locked,
};

pub async fn open_session(account_json: String) -> Result<OpenSessionResponse, MailJniError> {
    let mut account: AccountConfig = serde_json::from_str(&account_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_account_config(&account)?;
    let config = runtime_config().lock().await.clone();
    validate_account_runtime_policy(&account, &config)?;
    let imap_timeout = Duration::from_millis(account.imap.timeout_ms);
    tokio::time::timeout(
        imap_timeout,
        validate_account_network_targets(&account, &config),
    )
    .await
    .map_err(|_| MailJniError::Network("IMAP target validation timed out".to_string()))??;
    info!(
        imap_host = %account.imap.host,
        imap_port = account.imap.port,
        imap_tls = ?account.imap.tls,
        smtp_configured = account.smtp.is_some(),
        auth = account.credential.kind(),
        "opening mail session"
    );
    let imap = tokio::time::timeout(imap_timeout, connect_imap(&mut account))
        .await
        .map_err(|_| MailJniError::Network("IMAP connection timed out".to_string()))??;
    let id = next_random_positive_id(&NEXT_SESSION_ID, |id| {
        SESSIONS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&id)
    });
    SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            id,
            Arc::new(Mutex::new(MailSession {
                account,
                imap: ImapState::Authenticated(imap),
                qresync_enabled: false,
            })),
        );
    info!(session_id = id, "mail session opened");
    Ok(OpenSessionResponse { session_id: id })
}

pub async fn check_smtp_connection(account_json: String) -> Result<Value, MailJniError> {
    let account: AccountConfig = serde_json::from_str(&account_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_account_config(&account)?;
    let config = runtime_config().lock().await.clone();
    validate_credential_runtime_policy(&account.credential, &config)?;
    let smtp = account.smtp.clone().ok_or_else(|| {
        MailJniError::InvalidRequest("account has no SMTP server config".to_string())
    })?;
    let allowed_ports = config.effective_allowed_ports();
    if !allowed_ports.is_empty() {
        validate_server_allowed_port("smtp", smtp.port, &allowed_ports)?;
    }
    info!(
        smtp_host = %smtp.host,
        smtp_port = smtp.port,
        smtp_tls = ?smtp.tls,
        auth = account.credential.kind(),
        "checking SMTP connection"
    );
    let timeout = Duration::from_millis(smtp.timeout_ms);
    match tokio::time::timeout(timeout, async {
        validate_runtime_host_target(&smtp.host, "smtp.host", &config)
            .await
            .map_err(SmtpSendError::Other)?;
        let addrs = resolve_runtime_host_socket_addrs(&smtp.host, "smtp.host", smtp.port, &config)
            .await
            .map_err(SmtpSendError::Other)?;
        check_smtp_over_vetted_addrs(
            &account,
            &smtp,
            &config.sending.allowed_smtp_auth_mechanisms,
            &addrs,
            timeout,
            &decode_custom_trust_anchors(&config).map_err(SmtpSendError::Other)?,
        )
        .await
    })
    .await
    {
        Err(_) => Err(MailJniError::Network(
            "SMTP connection check timed out".to_string(),
        )),
        Ok(Ok(())) => Ok(json!({ "ok": true })),
        Ok(Err(SmtpSendError::Other(error))) => Err(error),
        Ok(Err(SmtpSendError::Auth(error) | SmtpSendError::Smtp(error))) => {
            Err(MailJniError::Server(error.to_string()))
        }
    }
}

fn validate_account_config(account: &AccountConfig) -> Result<(), MailJniError> {
    validate_non_empty_clean("email", &account.email)?;
    validate_non_empty_clean("username", &account.username)?;
    validate_credential(&account.credential)?;
    validate_server_config("imap", &account.imap)?;
    if let Some(smtp) = &account.smtp {
        validate_server_config("smtp", smtp)?;
    }
    Ok(())
}

fn validate_credential(credential: &Credential) -> Result<(), MailJniError> {
    match credential {
        Credential::Password { secret } => validate_non_empty_clean("password", secret),
        Credential::OAuth { access_token } => validate_non_empty_clean("accessToken", access_token),
    }
}

fn validate_server_config(name: &str, server: &ServerConfig) -> Result<(), MailJniError> {
    validate_non_empty_clean(&format!("{name}.host"), &server.host)?;
    if server
        .host
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte == b'/' || byte == b'\\')
    {
        return Err(MailJniError::InvalidRequest(format!(
            "{name}.host must be a hostname, not a URL or path"
        )));
    }
    if server.port == 0 {
        return Err(MailJniError::InvalidRequest(format!(
            "{name}.port must be greater than zero"
        )));
    }
    if server.timeout_ms == 0 {
        return Err(MailJniError::InvalidRequest(format!(
            "{name}.timeoutMs must be greater than zero"
        )));
    }
    Ok(())
}

fn validate_account_runtime_policy(
    account: &AccountConfig,
    config: &RuntimeConfig,
) -> Result<(), MailJniError> {
    validate_credential_runtime_policy(&account.credential, config)?;
    let allowed_ports = config.effective_allowed_ports();
    if !allowed_ports.is_empty() {
        validate_server_allowed_port("imap", account.imap.port, &allowed_ports)?;
        if let Some(smtp) = &account.smtp {
            validate_server_allowed_port("smtp", smtp.port, &allowed_ports)?;
        }
    }
    if let Some(max_sessions) = config.limits.max_sessions
        && SESSIONS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            >= max_sessions
    {
        return Err(MailJniError::InvalidRequest(format!(
            "open session count exceeds limits.maxSessions {max_sessions}"
        )));
    }
    Ok(())
}

async fn validate_account_network_targets(
    account: &AccountConfig,
    config: &RuntimeConfig,
) -> Result<(), MailJniError> {
    validate_runtime_host_target(&account.imap.host, "imap.host", config).await?;
    if let Some(smtp) = &account.smtp {
        validate_runtime_host_target(&smtp.host, "smtp.host", config).await?;
    }
    Ok(())
}

fn validate_credential_runtime_policy(
    credential: &Credential,
    config: &RuntimeConfig,
) -> Result<(), MailJniError> {
    match credential {
        Credential::Password { .. } if !config.password_auth_allowed() => {
            Err(MailJniError::InvalidRequest(
                "password authentication is disabled by runtime config".to_string(),
            ))
        }
        Credential::OAuth { .. } if !config.oauth_allowed() => Err(MailJniError::InvalidRequest(
            "OAuth authentication is disabled by runtime config".to_string(),
        )),
        _ => Ok(()),
    }
}

fn validate_server_allowed_port(
    name: &str,
    port: u16,
    allowed_ports: &[u16],
) -> Result<(), MailJniError> {
    if !allowed_ports.contains(&port) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name}.port {port} is not allowed by runtime config"
        )));
    }
    Ok(())
}

fn validate_non_empty_clean(name: &str, value: &str) -> Result<(), MailJniError> {
    if value.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not be empty"
        )));
    }
    if value.contains(['\r', '\n', '\0']) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not contain CR, LF, or NUL"
        )));
    }
    Ok(())
}

pub async fn close_session(session_id: i64) -> Result<Value, MailJniError> {
    info!(session_id, "closing mail session");
    let session = SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&session_id)
        .ok_or(MailJniError::NotFound)?;
    let mut locked = session.lock().await;
    let imap = std::mem::replace(&mut locked.imap, ImapState::Disconnected);
    match imap {
        ImapState::Authenticated(session) => {
            if let Err(error) = session.logout().await {
                warn!(session_id, error = ?error, "failed to logout authenticated IMAP session");
            }
        }
        ImapState::Selected { session, .. } => {
            if let Err(error) = session.logout().await {
                warn!(session_id, error = ?error, "failed to logout selected IMAP session");
            }
        }
        ImapState::Disconnected => {}
    }
    info!(session_id, "mail session closed");
    Ok(json!({}))
}

/// Removes a session without performing an asynchronous logout.
#[doc(hidden)]
pub fn discard_session(session_id: i64) {
    SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&session_id);
}

pub async fn list_mailboxes(session_id: i64) -> Result<Vec<MailboxInfo>, MailJniError> {
    list_mailboxes_with_command(session_id, false).await
}

pub async fn list_subscribed_mailboxes(session_id: i64) -> Result<Vec<MailboxInfo>, MailJniError> {
    list_mailboxes_with_command(session_id, true).await
}

async fn list_mailboxes_with_command(
    session_id: i64,
    subscribed_only: bool,
) -> Result<Vec<MailboxInfo>, MailJniError> {
    with_session(session_id, |session| async move {
        debug!(session_id, subscribed_only, "listing mailboxes");
        let mut locked = session.lock().await;
        let mut retried = false;
        let raw = loop {
            let result = async {
                ensure_authenticated(&mut locked).await?;
                match &mut locked.imap {
                    ImapState::Authenticated(session) => {
                        if subscribed_only {
                            session.lsub("", "*").await.map_err(map_imap_error)
                        } else {
                            session.list("", "*").await.map_err(map_imap_error)
                        }
                    }
                    _ => unreachable!(),
                }
            }
            .await;
            match result {
                Ok(raw) => break raw,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        let mailboxes = parse_mailbox_list(&raw);
        info!(
            session_id,
            mailbox_count = mailboxes.len(),
            subscribed_only,
            "mailboxes listed"
        );
        Ok(mailboxes)
    })
    .await
}

pub async fn discover_special_folders(session_id: i64) -> Result<SpecialFolders, MailJniError> {
    let mailboxes = list_mailboxes(session_id).await?;
    let folders = special_folders(&mailboxes);
    info!(
        session_id,
        inbox = folders.inbox.is_some(),
        sent = folders.sent.is_some(),
        drafts = folders.drafts.is_some(),
        trash = folders.trash.is_some(),
        archive = folders.archive.is_some(),
        junk = folders.junk.is_some(),
        "special folders discovered"
    );
    Ok(folders)
}

pub async fn capabilities(
    session_id: i64,
    refresh: bool,
) -> Result<ImapCapabilities, MailJniError> {
    with_session(session_id, |session| async move {
        debug!(session_id, refresh, "reading IMAP capabilities");
        let mut locked = session.lock().await;
        ensure_connected(&mut locked).await?;
        if refresh {
            let mut retried = false;
            loop {
                let result = match &mut locked.imap {
                    ImapState::Authenticated(session) => {
                        session.refresh_capabilities().await.map_err(map_imap_error)
                    }
                    ImapState::Selected { session, .. } => {
                        session.refresh_capabilities().await.map_err(map_imap_error)
                    }
                    ImapState::Disconnected => return Err(MailJniError::NotFound),
                };
                match result {
                    Ok(()) => break,
                    Err(error) if !retried && should_retry_read_error(&error) => {
                        retried = true;
                        reconnect_locked(session_id, &mut locked).await?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        let capabilities = match &locked.imap {
            ImapState::Authenticated(session) => ImapCapabilities::from(&session.capabilities),
            ImapState::Selected { session, .. } => ImapCapabilities::from(&session.capabilities),
            ImapState::Disconnected => return Err(MailJniError::NotFound),
        };
        info!(
            session_id,
            refresh,
            idle = capabilities.idle,
            move_ext = capabilities.move_ext,
            uidplus = capabilities.uidplus,
            "IMAP capabilities read"
        );
        Ok(capabilities)
    })
    .await
}

pub async fn mailbox_stats(session_id: i64, mailbox: String) -> Result<MailboxStats, MailJniError> {
    validate_mailbox_name(&mailbox)?;
    with_session(session_id, |session| async move {
        debug!(session_id, mailbox = %mailbox, "fetching mailbox stats");
        let mut locked = session.lock().await;
        let mut retried = false;
        let raw = loop {
            let result = async {
                ensure_authenticated(&mut locked).await?;
                match &mut locked.imap {
                    ImapState::Authenticated(session) => {
                        let items = if session.capabilities.condstore {
                            &[
                                "MESSAGES",
                                "RECENT",
                                "UIDNEXT",
                                "UIDVALIDITY",
                                "UNSEEN",
                                "HIGHESTMODSEQ",
                            ][..]
                        } else {
                            &["MESSAGES", "RECENT", "UIDNEXT", "UIDVALIDITY", "UNSEEN"][..]
                        };
                        session
                            .status(&mailbox, items)
                            .await
                            .map_err(map_imap_error)
                    }
                    _ => unreachable!(),
                }
            }
            .await;
            match result {
                Ok(raw) => break raw,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        let stats = parse_mailbox_status(&raw, &mailbox);
        info!(
            session_id,
            mailbox = %stats.mailbox,
            messages = stats.messages,
            unseen = stats.unseen,
            "mailbox stats fetched"
        );
        Ok(stats)
    })
    .await
}

pub async fn mailbox_quota(session_id: i64, mailbox: String) -> Result<MailboxQuota, MailJniError> {
    validate_mailbox_name(&mailbox)?;
    with_session(session_id, |session| async move {
        debug!(session_id, mailbox = %mailbox, "fetching mailbox quota");
        let mut locked = session.lock().await;
        let mut retried = false;
        let raw = loop {
            let result = async {
                ensure_authenticated(&mut locked).await?;
                match &mut locked.imap {
                    ImapState::Authenticated(session) => {
                        if !session.capabilities.quota {
                            return Err(MailJniError::UnsupportedAuth(
                                "server does not advertise QUOTA".to_string(),
                            ));
                        }
                        session
                            .get_quota_root(&mailbox)
                            .await
                            .map_err(map_imap_error)
                    }
                    _ => unreachable!(),
                }
            }
            .await;
            match result {
                Ok(raw) => break raw,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        let quota = parse_mailbox_quota(&raw, &mailbox);
        info!(
            session_id,
            mailbox = %quota.mailbox,
            root_count = quota.roots.len(),
            resource_count = quota.resources.len(),
            "mailbox quota fetched"
        );
        Ok(quota)
    })
    .await
}

pub async fn namespace(session_id: i64) -> Result<ImapNamespace, MailJniError> {
    with_session(session_id, |session| async move {
        debug!(session_id, "fetching IMAP namespace");
        let mut locked = session.lock().await;
        let mut retried = false;
        let raw = loop {
            let result = async {
                ensure_authenticated(&mut locked).await?;
                match &mut locked.imap {
                    ImapState::Authenticated(session) => {
                        if !session.capabilities.namespace {
                            return Err(MailJniError::UnsupportedAuth(
                                "server does not advertise NAMESPACE".to_string(),
                            ));
                        }
                        session.namespace().await.map_err(map_imap_error)
                    }
                    _ => unreachable!(),
                }
            }
            .await;
            match result {
                Ok(raw) => break raw,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        let namespace = parse_namespace(&raw);
        info!(
            session_id,
            personal_count = namespace.personal.len(),
            other_users_count = namespace.other_users.len(),
            shared_count = namespace.shared.len(),
            "IMAP namespace fetched"
        );
        Ok(namespace)
    })
    .await
}

async fn with_session<T, F, Fut>(session_id: i64, f: F) -> Result<T, MailJniError>
where
    F: FnOnce(Arc<Mutex<MailSession>>) -> Fut,
    Fut: std::future::Future<Output = Result<T, MailJniError>>,
{
    let session = SESSIONS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&session_id)
        .cloned()
        .ok_or_else(|| {
            warn!(session_id, "session lookup failed");
            MailJniError::NotFound
        })?;
    f(session).await
}

async fn reconnect_locked(session_id: i64, session: &mut MailSession) -> Result<(), MailJniError> {
    warn!(session_id, "reconnecting IMAP session");
    reconnect(session).await?;
    info!(session_id, "IMAP session reconnected");
    Ok(())
}

async fn reconnect(session: &mut MailSession) -> Result<(), MailJniError> {
    session.imap = ImapState::Disconnected;
    session.qresync_enabled = false;
    let timeout = Duration::from_millis(session.account.imap.timeout_ms);
    let auth = tokio::time::timeout(timeout, connect_imap(&mut session.account))
        .await
        .map_err(|_| MailJniError::Network("IMAP connection timed out".to_string()))??;
    session.imap = ImapState::Authenticated(auth);
    Ok(())
}

/// Replace a missing or unusable connection. Without this a session would
/// stay unusable after any error that dropped its connection.
async fn ensure_connected(session: &mut MailSession) -> Result<(), MailJniError> {
    if session.imap.needs_reconnect() {
        warn!("IMAP connection is unusable; reconnecting");
        reconnect(session).await?;
    }
    Ok(())
}

fn should_retry_read_error(error: &MailJniError) -> bool {
    matches!(error, MailJniError::Network(_))
}

async fn store_flag(
    session_id: i64,
    mailbox: String,
    uid_set: String,
    flag: String,
    enabled: bool,
) -> Result<Value, MailJniError> {
    validate_uid_set(&uid_set)?;
    validate_flag(&flag)?;
    with_session(session_id, |session| async move {
        debug!(session_id, mailbox = %mailbox, uid_set = %uid_set, flag = %flag, enabled, "storing message flag");
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &mailbox, false).await?;
        let session = selected_mut(&mut locked)?;
        session
            .uid_store(
                &uid_set,
                if enabled {
                    StoreAction::Add
                } else {
                    StoreAction::Remove
                },
                &[parse_flag(&flag)],
            )
            .await
            .map_err(map_imap_error)?;
        info!(session_id, mailbox = %mailbox, uid_set = %uid_set, flag = %flag, enabled, "message flag stored");
        Ok(json!({}))
    })
    .await
}

async fn ensure_authenticated(session: &mut MailSession) -> Result<(), MailJniError> {
    ensure_connected(session).await?;
    let imap = std::mem::replace(&mut session.imap, ImapState::Disconnected);
    session.imap = match imap {
        ImapState::Selected {
            mailbox,
            read_only,
            session: selected,
        } => {
            debug!("unselecting mailbox to return IMAP session to authenticated state");
            ImapState::Authenticated(unselect_mailbox(selected, &mailbox, read_only).await?)
        }
        other => other,
    };
    Ok(())
}

/// Deselect a mailbox without expunging it, also on servers without UNSELECT.
async fn unselect_mailbox(
    mut selected: SelectedSession,
    mailbox: &str,
    read_only: bool,
) -> Result<AuthSession, MailJniError> {
    if selected.supports_unselect() {
        return selected.unselect().await.map_err(map_imap_error);
    }
    if !read_only {
        // CLOSE expunges unless the mailbox was opened by EXAMINE
        // (RFC 3501 §6.4.2).
        match selected.open_mailbox(mailbox, true).await {
            Ok(()) => {}
            // A failed EXAMINE leaves no mailbox selected.
            Err(ClientError::CommandFailed(_)) => return Ok(selected.transition_state()),
            Err(error) => return Err(map_imap_error(error)),
        }
    }
    selected.close_mailbox().await.map_err(map_imap_error)
}

async fn select_mailbox_locked(
    session: &mut MailSession,
    mailbox: &str,
    read_only: bool,
) -> Result<(), MailJniError> {
    ensure_connected(session).await?;
    let already_selected = matches!(
        &session.imap,
        ImapState::Selected {
            mailbox: selected,
            read_only: current_read_only,
            ..
        } if selected == mailbox && *current_read_only == read_only
    );
    if already_selected {
        debug!(mailbox, read_only, "mailbox already selected");
        return Ok(());
    }
    debug!(mailbox, read_only, "opening mailbox");
    // Until the command completes the state is unknown, also if this future
    // is dropped. SELECT and EXAMINE deselect any previous mailbox.
    let (imap, result) = match std::mem::replace(&mut session.imap, ImapState::Disconnected) {
        ImapState::Authenticated(imap) => open_mailbox(imap, mailbox, read_only).await,
        ImapState::Selected { session: imap, .. } => open_mailbox(imap, mailbox, read_only).await,
        ImapState::Disconnected => return Err(MailJniError::NotFound),
    };
    session.imap = imap;
    result.map_err(map_imap_error)
}

async fn open_mailbox<S>(
    mut imap: Session<S, Tls>,
    mailbox: &str,
    read_only: bool,
) -> (ImapState, Result<(), ClientError>) {
    match imap.open_mailbox(mailbox, read_only).await {
        Ok(()) => (
            ImapState::Selected {
                mailbox: mailbox.to_string(),
                read_only,
                session: imap.transition_state(),
            },
            Ok(()),
        ),
        // The server refused: the connection stays authenticated, with no
        // mailbox selected (RFC 3501 §6.3.1).
        Err(error @ ClientError::CommandFailed(_)) => (
            ImapState::Authenticated(imap.transition_state()),
            Err(error),
        ),
        Err(error) => (ImapState::Disconnected, Err(error)),
    }
}

fn selected_mut(session: &mut MailSession) -> Result<&mut SelectedSession, MailJniError> {
    match &mut session.imap {
        ImapState::Selected { session, .. } => Ok(session),
        _ => Err(MailJniError::Internal(
            "mailbox is not selected".to_string(),
        )),
    }
}

fn authenticated_mut(session: &mut MailSession) -> Result<&mut AuthSession, MailJniError> {
    match &mut session.imap {
        ImapState::Authenticated(session) => Ok(session),
        _ => Err(MailJniError::Internal(
            "mailbox session is not authenticated".to_string(),
        )),
    }
}

type MailboxCommandFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Vec<u8>, imap_rs::client::ClientError>> + Send + 'a,
    >,
>;

async fn run_authenticated_mailbox_command<F>(
    session_id: i64,
    operation: &'static str,
    mailbox: String,
    command: F,
) -> Result<Value, MailJniError>
where
    F: for<'a> FnOnce(&'a mut AuthSession, String) -> MailboxCommandFuture<'a>,
{
    validate_mailbox_name(&mailbox)?;
    with_session(session_id, |session| async move {
        info!(session_id, mailbox = %mailbox, operation, "running mailbox command");
        let mut locked = session.lock().await;
        ensure_authenticated(&mut locked).await?;
        match &mut locked.imap {
            ImapState::Authenticated(session) => {
                command(session, mailbox.clone())
                    .await
                    .map_err(map_imap_error)?;
            }
            _ => unreachable!(),
        }
        info!(session_id, mailbox = %mailbox, operation, "mailbox command completed");
        Ok(json!({}))
    })
    .await
}

fn validate_mailbox_name(mailbox: &str) -> Result<(), MailJniError> {
    if mailbox.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "mailbox must not be empty".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
