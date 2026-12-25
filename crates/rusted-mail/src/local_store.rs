use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(feature = "turso-native-sync")]
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::redirect::Policy;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest as Sha1Digest, Sha1};
use tokio::sync::{Mutex, MutexGuard};
use tracing::warn;
use turso::{Connection, EncryptionOpts, params};

use crate::crypto::validate_openpgp_public_material;
use crate::dns_config::{current_runtime_config, reqwest_client_builder_with_config};
use crate::error::MailJniError;
use crate::mail::expand_uid_set_values;
use crate::models::{
    AccountStoreUpsertRequest, Credential, CryptoKeyMaterial, CryptoPolicyStatus, CryptoProtocol,
    CryptoRevocationMode, CryptoRevocationStatus, CryptoTrustAnchorImportRequest,
    CryptoTrustDecision, CryptoTrustDiscoveryMode, CryptoTrustPolicy,
    CryptoTrustPolicyUpsertRequest, CryptoTrustRecord, CryptoTrustRecordKind,
    CryptoTrustRecordListRequest, CryptoTrustRecordUpsertRequest, CryptoTrustScope,
    CryptoTrustSource, CryptoTrustStatus, CryptoVerificationOptions, LocalMailboxState,
    LocalMessageRecord, LocalMessageUpsertRequest, LocalSearchRequest, LocalStoreBackend,
    MessageBody, MessageCryptoStatus, MessageSummary, OfflineOperation, OfflineOperationKind,
    OfflineOperationRequest, OfflineOperationStatus, RuntimeConfig, StoreSyncStats,
    StoredAccountProfile, StoredAccountRecord, TursoCloudConfig, TursoStoreConfig,
};
use crate::network_security::{
    limited_response_bytes, parse_public_https_url, validate_public_hostname,
};

static LOCAL_STORE: std::sync::LazyLock<Mutex<Option<StoreBackend>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));
static LOCAL_STORE_IO: std::sync::LazyLock<Mutex<()>> = std::sync::LazyLock::new(|| Mutex::new(()));
static NEXT_OPERATION_ID: AtomicI64 = AtomicI64::new(1);
static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(1);
const MAX_REVOCATION_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_WKD_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoreSnapshot {
    version: u32,
    #[serde(default)]
    messages: Vec<LocalMessageRecord>,
    #[serde(default)]
    mailbox_states: Vec<LocalMailboxState>,
    #[serde(default)]
    operations: Vec<OfflineOperation>,
    #[serde(default)]
    crypto_trust_records: Vec<CryptoTrustRecord>,
    #[serde(default)]
    crypto_trust_policies: Vec<CryptoTrustPolicy>,
}

#[derive(Clone)]
enum StoreBackend {
    Json(PathBuf),
    Turso(Arc<TursoStore>),
}

struct TursoStore {
    conn: Connection,
    #[cfg(feature = "turso-native-sync")]
    sync: Option<turso::sync::Database>,
    #[cfg(feature = "turso-native-sync")]
    remote_passthrough: bool,
}

pub(crate) async fn configure_local_store(config: &RuntimeConfig) -> Result<(), MailJniError> {
    let backend = match config.effective_local_store_backend() {
        LocalStoreBackend::Json => configure_json_store(config.effective_local_store_path())?,
        LocalStoreBackend::TursoEncrypted => Some(StoreBackend::Turso(Arc::new(
            open_turso_local(required_turso_config(config)?).await?,
        ))),
        LocalStoreBackend::TursoCloudSync => Some(StoreBackend::Turso(Arc::new(
            open_turso_sync(required_turso_config(config)?, false).await?,
        ))),
        LocalStoreBackend::TursoCloudRemote => Some(StoreBackend::Turso(Arc::new(
            open_turso_sync(required_turso_config(config)?, true).await?,
        ))),
    };

    if let Some(backend) = &backend {
        let snapshot = read_locked_snapshot(backend).await?;
        let next_id = snapshot
            .operations
            .iter()
            .map(|operation| operation.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        NEXT_OPERATION_ID.store(next_id.max(1), Ordering::Relaxed);
    }

    *LOCAL_STORE.lock().await = backend;
    Ok(())
}

fn configure_json_store(path: Option<&str>) -> Result<Option<StoreBackend>, MailJniError> {
    let normalized = path.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    });

    if let Some(path) = &normalized {
        ensure_store_file(path)?;
    }

    Ok(normalized.map(StoreBackend::Json))
}

fn required_turso_config(config: &RuntimeConfig) -> Result<&TursoStoreConfig, MailJniError> {
    config.effective_turso_store().ok_or_else(|| {
        MailJniError::InvalidRequest(
            "tursoStore is required for Turso local store backends".to_string(),
        )
    })
}

async fn active_store() -> Result<StoreBackend, MailJniError> {
    LOCAL_STORE
        .lock()
        .await
        .clone()
        .ok_or_else(|| MailJniError::InvalidRequest("local store is not configured".to_string()))
}

async fn active_store_optional() -> Option<StoreBackend> {
    LOCAL_STORE.lock().await.clone()
}

async fn open_turso_local(config: &TursoStoreConfig) -> Result<TursoStore, MailJniError> {
    let path = required_path(config)?;
    ensure_parent(path)?;
    let hexkey = required_hex_key(config)?;
    let cipher = validate_local_cipher(&config.cipher)?;
    let db = turso::Builder::new_local(path.to_string_lossy().as_ref())
        .experimental_encryption(true)
        .with_encryption(EncryptionOpts {
            cipher,
            hexkey: hexkey.to_string(),
        })
        .build()
        .await
        .map_err(map_turso_error)?;
    let conn = db.connect().map_err(map_turso_error)?;
    initialize_turso_schema(&conn).await?;
    Ok(TursoStore {
        conn,
        #[cfg(feature = "turso-native-sync")]
        sync: None,
        #[cfg(feature = "turso-native-sync")]
        remote_passthrough: false,
    })
}

async fn open_turso_sync(
    config: &TursoStoreConfig,
    remote_passthrough: bool,
) -> Result<TursoStore, MailJniError> {
    validate_turso_cloud_config(config)?;
    open_turso_sync_inner(config, remote_passthrough).await
}

#[cfg(feature = "turso-native-sync")]
async fn open_turso_sync_inner(
    config: &TursoStoreConfig,
    remote_passthrough: bool,
) -> Result<TursoStore, MailJniError> {
    let cloud = required_cloud_config(config)?;

    let path = if remote_passthrough {
        ":memory:".to_string()
    } else {
        let path = required_path(config)?;
        ensure_parent(path)?;
        path.to_string_lossy().to_string()
    };

    let cipher =
        turso::sync::RemoteEncryptionCipher::from_str(cloud.remote_encryption_cipher.trim())
            .map_err(MailJniError::InvalidRequest)?;
    let mut builder = turso::sync::Builder::new_remote(&path)
        .with_remote_url(cloud.remote_url.trim())
        .with_auth_token(cloud.auth_token.trim())
        .bootstrap_if_empty(cloud.bootstrap_if_empty)
        .with_remote_encryption(
            cloud
                .remote_encryption_key_base64
                .as_deref()
                .unwrap_or_default(),
            cipher,
        );
    builder = builder.with_client_name("rusted-mail");
    let sync = builder.build().await.map_err(map_turso_error)?;
    let conn = sync.connect().await.map_err(map_turso_error)?;
    initialize_turso_schema(&conn).await?;
    if remote_passthrough {
        sync.push().await.map_err(map_turso_error)?;
    }
    Ok(TursoStore {
        conn,
        sync: Some(sync),
        remote_passthrough,
    })
}

#[cfg(not(feature = "turso-native-sync"))]
#[allow(clippy::unused_async)] // Keeps both feature variants callable through one async path.
async fn open_turso_sync_inner(
    _config: &TursoStoreConfig,
    _remote_passthrough: bool,
) -> Result<TursoStore, MailJniError> {
    Err(MailJniError::InvalidRequest(
        "Turso Cloud sync requires the turso-native-sync Cargo feature, which uses Turso's native-tls sync dependency; the default build is rustls-only".to_string(),
    ))
}

fn validate_turso_cloud_config(config: &TursoStoreConfig) -> Result<(), MailJniError> {
    let cloud = required_cloud_config(config)?;
    if cloud
        .remote_encryption_key_base64
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(MailJniError::InvalidRequest(
            "remoteEncryptionKeyBase64 is required when account credentials may sync to Turso Cloud"
                .to_string(),
        ));
    }
    Ok(())
}

fn required_path(config: &TursoStoreConfig) -> Result<&Path, MailJniError> {
    let value = config
        .path
        .as_deref()
        .ok_or_else(|| MailJniError::InvalidRequest("tursoStore.path is required".to_string()))?
        .trim();
    if value.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "tursoStore.path must not be empty".to_string(),
        ));
    }
    Ok(Path::new(value))
}

fn required_cloud_config(config: &TursoStoreConfig) -> Result<&TursoCloudConfig, MailJniError> {
    let cloud = config.cloud.as_ref().ok_or_else(|| {
        MailJniError::InvalidRequest("tursoStore.cloud is required for cloud backends".to_string())
    })?;
    if cloud.remote_url.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "remoteUrl must not be empty".to_string(),
        ));
    }
    if cloud.auth_token.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "authToken must not be empty".to_string(),
        ));
    }
    Ok(cloud)
}

fn required_hex_key(config: &TursoStoreConfig) -> Result<&str, MailJniError> {
    let key = config
        .hex_key
        .as_deref()
        .ok_or_else(|| MailJniError::InvalidRequest("hexKey is required".to_string()))?
        .trim();
    if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MailJniError::InvalidRequest(
            "hexKey must be 64 ASCII hex characters".to_string(),
        ));
    }
    Ok(key)
}

fn validate_local_cipher(cipher: &str) -> Result<String, MailJniError> {
    const SUPPORTED: &[&str] = &[
        "aegis256",
        "aegis256x2",
        "aegis128l",
        "aegis128x2",
        "aegis128x4",
        "aes256gcm",
        "aes128gcm",
    ];
    let normalized = cipher.trim().to_ascii_lowercase();
    if SUPPORTED.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(MailJniError::InvalidRequest(format!(
            "unsupported local Turso cipher: {cipher}"
        )))
    }
}

fn ensure_parent(path: &Path) -> Result<(), MailJniError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            MailJniError::Internal(format!("failed to create store directory: {e}"))
        })?;
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)] // Used directly as a Result::map_err callback.
fn map_turso_error(error: turso::Error) -> MailJniError {
    MailJniError::Internal(format!("turso store error: {error}"))
}

async fn initialize_turso_schema(conn: &Connection) -> Result<(), MailJniError> {
    for statement in TURSO_SCHEMA_STATEMENTS {
        conn.execute(statement, ()).await.map_err(map_turso_error)?;
    }
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', '1')",
        (),
    )
    .await
    .map_err(map_turso_error)?;
    Ok(())
}

const TURSO_SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        display_name TEXT,
        protocol TEXT NOT NULL,
        profile_json TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS account_credentials (
        account_id TEXT PRIMARY KEY,
        credential_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS messages (
        account_id TEXT NOT NULL,
        mailbox TEXT NOT NULL,
        uid INTEGER NOT NULL,
        data_json TEXT NOT NULL,
        search_text TEXT NOT NULL,
        deleted INTEGER NOT NULL,
        date TEXT,
        internal_date TEXT,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, mailbox, uid)
    )",
    "CREATE TABLE IF NOT EXISTS mailbox_states (
        account_id TEXT NOT NULL,
        mailbox TEXT NOT NULL,
        data_json TEXT NOT NULL,
        uid_validity INTEGER,
        uid_next INTEGER,
        highest_mod_seq INTEGER,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, mailbox)
    )",
    "CREATE TABLE IF NOT EXISTS offline_operations (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        status TEXT NOT NULL,
        data_json TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS crypto_trust_records (
        id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        scope_value TEXT NOT NULL,
        protocol TEXT,
        decision TEXT NOT NULL,
        data_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, id)
    )",
    "CREATE TABLE IF NOT EXISTS crypto_trust_policies (
        account_id TEXT PRIMARY KEY,
        data_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
    )",
];

async fn read_snapshot_from_backend(backend: &StoreBackend) -> Result<StoreSnapshot, MailJniError> {
    match backend {
        StoreBackend::Json(path) => read_snapshot_at(path),
        StoreBackend::Turso(store) => read_turso_snapshot(store).await,
    }
}

async fn write_snapshot_to_backend(
    guard: MutexGuard<'static, ()>,
    backend: &StoreBackend,
    snapshot: StoreSnapshot,
) -> Result<(), MailJniError> {
    match backend {
        StoreBackend::Json(path) => write_snapshot_at(path, &snapshot),
        StoreBackend::Turso(store) => {
            commit_turso_write(guard, Arc::clone(store), |store| async move {
                write_turso_snapshot(&store, &snapshot).await
            })
            .await
        }
    }
}

/// Runs `write` in one transaction, then publishes it to a remote-only store.
///
/// The work owns the store guard and runs in its own task, so a caller that is
/// cancelled mid-write can neither leave the shared connection inside an open
/// transaction nor let another operation use it early.
async fn commit_turso_write<F, Fut>(
    guard: MutexGuard<'static, ()>,
    store: Arc<TursoStore>,
    write: F,
) -> Result<(), MailJniError>
where
    F: FnOnce(Arc<TursoStore>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), MailJniError>> + Send + 'static,
{
    tokio::spawn(async move {
        let _store_guard = guard;
        // Only a panicking writer can leave a transaction open.
        rollback_open_transaction(&store.conn).await?;
        store
            .conn
            .execute("BEGIN", ())
            .await
            .map_err(map_turso_error)?;
        let result = match write(Arc::clone(&store)).await {
            Ok(()) => store
                .conn
                .execute("COMMIT", ())
                .await
                .map(|_| ())
                .map_err(map_turso_error),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if let Err(rollback_error) = rollback_open_transaction(&store.conn).await {
                warn!(error = %rollback_error, "failed to roll back local store write");
            }
            return Err(error);
        }
        after_turso_write(&store).await
    })
    .await
    .map_err(|e| MailJniError::Internal(format!("local store write task failed: {e}")))?
}

async fn rollback_open_transaction(conn: &Connection) -> Result<(), MailJniError> {
    if !conn.is_autocommit().map_err(map_turso_error)? {
        conn.execute("ROLLBACK", ())
            .await
            .map_err(map_turso_error)?;
    }
    Ok(())
}

// The enabled feature variant awaits a remote pull.
#[cfg_attr(not(feature = "turso-native-sync"), allow(clippy::unused_async))]
async fn before_turso_read(store: &TursoStore) -> Result<(), MailJniError> {
    let _ = store;
    #[cfg(feature = "turso-native-sync")]
    if store.remote_passthrough
        && let Some(sync) = &store.sync
    {
        sync.pull().await.map_err(map_turso_error)?;
    }
    Ok(())
}

async fn read_locked_snapshot(backend: &StoreBackend) -> Result<StoreSnapshot, MailJniError> {
    let _store_guard = LOCAL_STORE_IO.lock().await;
    read_snapshot_from_backend(backend).await
}

async fn with_locked_snapshot<T, F>(backend: &StoreBackend, action: F) -> Result<T, MailJniError>
where
    F: FnOnce(StoreSnapshot) -> Result<T, MailJniError>,
{
    let snapshot = read_locked_snapshot(backend).await?;
    action(snapshot)
}

async fn update_locked_snapshot<T, F>(backend: &StoreBackend, action: F) -> Result<T, MailJniError>
where
    F: FnOnce(&mut StoreSnapshot) -> Result<T, MailJniError>,
{
    let store_guard = LOCAL_STORE_IO.lock().await;
    let mut snapshot = read_snapshot_from_backend(backend).await?;
    let value = action(&mut snapshot)?;
    write_snapshot_to_backend(store_guard, backend, snapshot).await?;
    Ok(value)
}

async fn after_turso_write(store: &TursoStore) -> Result<(), MailJniError> {
    let _ = store;
    #[cfg(feature = "turso-native-sync")]
    if store.remote_passthrough
        && let Some(sync) = &store.sync
    {
        sync.push().await.map_err(map_turso_error)?;
    }
    Ok(())
}

async fn read_turso_snapshot(store: &TursoStore) -> Result<StoreSnapshot, MailJniError> {
    before_turso_read(store).await?;
    Ok(StoreSnapshot {
        messages: read_json_rows(
            &store.conn,
            "SELECT data_json FROM messages",
            "cached message",
        )
        .await?,
        mailbox_states: read_json_rows(
            &store.conn,
            "SELECT data_json FROM mailbox_states",
            "mailbox state",
        )
        .await?,
        operations: read_json_rows(
            &store.conn,
            "SELECT data_json FROM offline_operations",
            "offline operation",
        )
        .await?,
        crypto_trust_records: read_json_rows(
            &store.conn,
            "SELECT data_json FROM crypto_trust_records",
            "crypto trust record",
        )
        .await?,
        crypto_trust_policies: read_json_rows(
            &store.conn,
            "SELECT data_json FROM crypto_trust_policies",
            "crypto trust policy",
        )
        .await?,
        ..StoreSnapshot::default()
    })
}

async fn write_turso_snapshot(
    store: &TursoStore,
    snapshot: &StoreSnapshot,
) -> Result<(), MailJniError> {
    write_turso_messages(&store.conn, &snapshot.messages).await?;
    write_turso_mailbox_states(&store.conn, &snapshot.mailbox_states).await?;
    write_turso_operations(&store.conn, &snapshot.operations).await?;
    write_turso_crypto_trust_records(&store.conn, &snapshot.crypto_trust_records).await?;
    write_turso_crypto_trust_policies(&store.conn, &snapshot.crypto_trust_policies).await
}

async fn read_json_rows<T>(
    conn: &Connection,
    sql: &str,
    row_name: &str,
) -> Result<Vec<T>, MailJniError>
where
    T: DeserializeOwned,
{
    let mut values = Vec::with_capacity(2);
    let mut rows = conn.query(sql, ()).await.map_err(map_turso_error)?;
    while let Some(row) = rows.next().await.map_err(map_turso_error)? {
        let json = row_text(&row, 0)?;
        values.push(
            serde_json::from_str(&json).map_err(|e| {
                MailJniError::Internal(format!("failed to parse {row_name} row: {e}"))
            })?,
        );
    }
    Ok(values)
}

async fn clear_turso_table(conn: &Connection, table: &str) -> Result<(), MailJniError> {
    conn.execute(format!("DELETE FROM {table}"), ())
        .await
        .map_err(map_turso_error)?;
    Ok(())
}

async fn write_turso_messages(
    conn: &Connection,
    messages: &[LocalMessageRecord],
) -> Result<(), MailJniError> {
    clear_turso_table(conn, "messages").await?;
    for message in messages {
        let data_json = serde_json::to_string(message).map_err(|e| {
            MailJniError::Internal(format!("failed to serialize cached message: {e}"))
        })?;
        conn.execute(
            "INSERT OR REPLACE INTO messages (
                    account_id, mailbox, uid, data_json, search_text, deleted, date,
                    internal_date, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                message.account_id.clone(),
                message.mailbox.clone(),
                i64::from(message.uid),
                data_json,
                local_search_text(message),
                message.deleted,
                message.date.clone(),
                message.internal_date.clone(),
                i64::try_from(message.updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map_err(map_turso_error)?;
    }
    Ok(())
}

async fn write_turso_mailbox_states(
    conn: &Connection,
    mailbox_states: &[LocalMailboxState],
) -> Result<(), MailJniError> {
    clear_turso_table(conn, "mailbox_states").await?;
    for state in mailbox_states {
        let data_json = serde_json::to_string(state).map_err(|e| {
            MailJniError::Internal(format!("failed to serialize mailbox state: {e}"))
        })?;
        conn.execute(
            "INSERT OR REPLACE INTO mailbox_states (
                    account_id, mailbox, data_json, uid_validity, uid_next,
                    highest_mod_seq, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                state.account_id.clone(),
                state.mailbox.clone(),
                data_json,
                opt_u64_i64(state.uid_validity),
                opt_u64_i64(state.uid_next),
                opt_u64_i64(state.highest_mod_seq),
                i64::try_from(state.updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map_err(map_turso_error)?;
    }
    Ok(())
}

async fn write_turso_operations(
    conn: &Connection,
    operations: &[OfflineOperation],
) -> Result<(), MailJniError> {
    clear_turso_table(conn, "offline_operations").await?;
    for operation in operations {
        let data_json = serde_json::to_string(operation).map_err(|e| {
            MailJniError::Internal(format!("failed to serialize offline operation: {e}"))
        })?;
        conn.execute(
            "INSERT OR REPLACE INTO offline_operations (
                    id, account_id, status, data_json, created_at_ms, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                operation.id,
                operation.account_id.clone(),
                format!("{:?}", operation.status).to_ascii_uppercase(),
                data_json,
                i64::try_from(operation.created_at_ms).unwrap_or(i64::MAX),
                i64::try_from(operation.updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map_err(map_turso_error)?;
    }
    Ok(())
}

async fn write_turso_crypto_trust_records(
    conn: &Connection,
    records: &[CryptoTrustRecord],
) -> Result<(), MailJniError> {
    clear_turso_table(conn, "crypto_trust_records").await?;
    for record in records {
        let data_json = serde_json::to_string(record).map_err(|e| {
            MailJniError::Internal(format!("failed to serialize crypto trust record: {e}"))
        })?;
        conn.execute(
            "INSERT OR REPLACE INTO crypto_trust_records (
                    id, account_id, scope, scope_value, protocol, decision, data_json, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                record.id.clone(),
                record.account_id.clone(),
                serde_json::to_string(&record.scope).map_err(|e| {
                    MailJniError::Internal(format!("failed to serialize trust scope: {e}"))
                })?,
                record.scope_value.clone(),
                record
                    .protocol
                    .map(|protocol| serde_json::to_string(&protocol))
                    .transpose()
                    .map_err(|e| MailJniError::Internal(format!(
                        "failed to serialize trust protocol: {e}"
                    )))?,
                serde_json::to_string(&record.decision).map_err(|e| {
                    MailJniError::Internal(format!("failed to serialize trust decision: {e}"))
                })?,
                data_json,
                i64::try_from(record.updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map_err(map_turso_error)?;
    }
    Ok(())
}

async fn write_turso_crypto_trust_policies(
    conn: &Connection,
    policies: &[CryptoTrustPolicy],
) -> Result<(), MailJniError> {
    clear_turso_table(conn, "crypto_trust_policies").await?;
    for policy in policies {
        let data_json = serde_json::to_string(policy).map_err(|e| {
            MailJniError::Internal(format!("failed to serialize crypto trust policy: {e}"))
        })?;
        conn.execute(
            "INSERT OR REPLACE INTO crypto_trust_policies (
                    account_id, data_json, updated_at_ms
                ) VALUES (?1, ?2, ?3)",
            params![
                policy.account_id.clone(),
                data_json,
                i64::try_from(policy.updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map_err(map_turso_error)?;
    }
    Ok(())
}

fn row_text(row: &turso::Row, index: usize) -> Result<String, MailJniError> {
    match row.get_value(index).map_err(map_turso_error)? {
        turso::Value::Text(value) => Ok(value),
        turso::Value::Null => Ok(String::new()),
        other => Err(MailJniError::Internal(format!(
            "unexpected Turso value at column {index}: {other:?}"
        ))),
    }
}

fn row_i64(row: &turso::Row, index: usize) -> Result<i64, MailJniError> {
    match row.get_value(index).map_err(map_turso_error)? {
        turso::Value::Integer(value) => Ok(value),
        other => Err(MailJniError::Internal(format!(
            "unexpected Turso value at column {index}: {other:?}"
        ))),
    }
}

async fn active_turso_store() -> Result<Arc<TursoStore>, MailJniError> {
    match active_store().await? {
        StoreBackend::Turso(store) => Ok(store),
        StoreBackend::Json(_) => Err(MailJniError::InvalidRequest(
            "account storage requires a Turso local store backend".to_string(),
        )),
    }
}

async fn existing_account_created_at(
    store: &TursoStore,
    account_id: &str,
) -> Result<Option<u64>, MailJniError> {
    before_turso_read(store).await?;
    let mut rows = store
        .conn
        .query(
            "SELECT created_at_ms FROM accounts WHERE id = ?1",
            [account_id.to_string()],
        )
        .await
        .map_err(map_turso_error)?;
    let Some(row) = rows.next().await.map_err(map_turso_error)? else {
        return Ok(None);
    };
    Ok(Some(row_i64(&row, 0)?.max(0).cast_unsigned()))
}

async fn read_account_records(
    store: &TursoStore,
    account_id: Option<&str>,
) -> Result<Vec<StoredAccountRecord>, MailJniError> {
    before_turso_read(store).await?;
    let sql = if account_id.is_some() {
        "SELECT a.profile_json, c.credential_json, a.created_at_ms, a.updated_at_ms
         FROM accounts a
         LEFT JOIN account_credentials c ON c.account_id = a.id
         WHERE a.id = ?1
         ORDER BY a.email, a.id"
    } else {
        "SELECT a.profile_json, c.credential_json, a.created_at_ms, a.updated_at_ms
         FROM accounts a
         LEFT JOIN account_credentials c ON c.account_id = a.id
         ORDER BY a.email, a.id"
    };
    let mut rows = if let Some(account_id) = account_id {
        store
            .conn
            .query(sql, [account_id.to_string()])
            .await
            .map_err(map_turso_error)?
    } else {
        store.conn.query(sql, ()).await.map_err(map_turso_error)?
    };
    let mut records = Vec::new();
    while let Some(row) = rows.next().await.map_err(map_turso_error)? {
        let profile: StoredAccountProfile = serde_json::from_str(&row_text(&row, 0)?)
            .map_err(|e| MailJniError::Internal(format!("failed to parse account profile: {e}")))?;
        let credential_json = row_text(&row, 1)?;
        let credential = if credential_json.is_empty() {
            None
        } else {
            Some(serde_json::from_str(&credential_json).map_err(|e| {
                MailJniError::Internal(format!("failed to parse account credential: {e}"))
            })?)
        };
        records.push(StoredAccountRecord {
            profile,
            credential,
            created_at_ms: row_i64(&row, 2)?.max(0).cast_unsigned(),
            updated_at_ms: row_i64(&row, 3)?.max(0).cast_unsigned(),
        });
    }
    Ok(records)
}

fn validate_account_profile(profile: &StoredAccountProfile) -> Result<(), MailJniError> {
    validate_clean_non_empty("account id", &profile.id)?;
    validate_clean_non_empty("account email", &profile.email)?;
    if let Some(path) = &profile.local_store_path {
        validate_clean_non_empty("localStorePath", path)?;
    }
    Ok(())
}

fn validate_clean_non_empty(name: &str, value: &str) -> Result<(), MailJniError> {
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

fn validate_account_credential_value(value: &Value) -> Result<(), MailJniError> {
    let credential: Credential = serde_json::from_value(value.clone())
        .map_err(|e| MailJniError::InvalidRequest(format!("invalid credential: {e}")))?;
    match credential {
        Credential::Password { secret } => validate_clean_non_empty("password", &secret),
        Credential::OAuth { access_token } => {
            validate_clean_non_empty("accessToken", &access_token)
        }
    }
}

fn opt_u64_i64(value: Option<u64>) -> Option<i64> {
    value.map(|value| i64::try_from(value).unwrap_or(i64::MAX))
}

mod accounts;
mod cache;
mod json_backend;
mod offline;
mod sync_store;
mod trust;

pub(crate) use accounts::*;
use cache::local_search_text;
pub(crate) use cache::*;
#[cfg(test)]
use cache::{empty_record, merge_body, merge_summary, message_matches_terms, normalized_terms};
pub(crate) use offline::*;
#[cfg(test)]
use offline::{apply_local_projection, canonical_flag, set_flag, validate_offline_request};
use offline::{validate_local_message, validate_mailbox_state};
pub(crate) use sync_store::*;
pub(crate) use trust::*;
#[cfg(test)]
use trust::{
    compact_header_base64, parse_revocation_response, parse_semicolon_params,
    unfolded_header_values, wkd_local_part_hash,
};

use json_backend::{ensure_store_file, now_ms, read_snapshot_at, write_snapshot_at};

#[cfg(test)]
mod tests;
