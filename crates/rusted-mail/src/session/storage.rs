//! Storage, account, trust, synchronization, and offline-operation façade.

use std::collections::{HashMap, HashSet};

use crate::local_store::{
    ModSeqAdvance, advance_base_mod_seq, advance_pending_mod_seqs, mark_operation_retryable,
};

use super::{
    Arc, CryptoTrustPolicy, CryptoTrustRecord, LocalMailboxState, LocalMessageRecord, MailJniError,
    MailboxStats, Mutex, OfflineOperation, OfflineOperationKind, OfflineOperationStatus,
    OfflineReplayResult, SESSIONS, StoreSyncStats, StoredAccountRecord, Value,
    delete_account_record, delete_crypto_trust_record, delete_local_message, delete_messages,
    enqueue_offline_operation, execute_turso_cloud_request, flag_messages, get_account_credential,
    get_account_record, get_crypto_trust_policy, get_local_mailbox_state, get_local_message,
    import_crypto_trust_anchors, json, list_account_records, list_crypto_trust_records,
    list_offline_operations, mailbox_stats, mark_operation_applied, mark_operation_conflicted,
    mark_operation_failed, mark_read, move_messages, pending_operation_count, pending_operations,
    runtime_config, save_draft, save_local_mailbox_state_json, search_local_messages, send_mail,
    store_sync_checkpoint, store_sync_pull, store_sync_push, update_account_credential,
    upsert_account_record, upsert_crypto_trust_policy, upsert_crypto_trust_record,
    upsert_local_messages, warn,
};

pub async fn local_upsert_messages(request_json: String) -> Result<Value, MailJniError> {
    let config = runtime_config().lock().await.clone();
    upsert_local_messages(request_json, config.effective_max_local_upsert_messages()).await
}

pub async fn local_search_messages(
    request_json: String,
) -> Result<Vec<LocalMessageRecord>, MailJniError> {
    let config = runtime_config().lock().await.clone();
    search_local_messages(
        request_json,
        config.effective_default_local_search_limit(),
        config.effective_max_local_search_limit(),
    )
    .await
}

pub async fn local_get_message(
    account_id: String,
    mailbox: String,
    uid: u32,
) -> Result<LocalMessageRecord, MailJniError> {
    get_local_message(account_id, mailbox, uid).await
}

pub async fn local_delete_message(
    account_id: String,
    mailbox: String,
    uid: u32,
) -> Result<Value, MailJniError> {
    delete_local_message(account_id, mailbox, uid).await
}

pub async fn local_save_mailbox_state(state_json: String) -> Result<Value, MailJniError> {
    save_local_mailbox_state_json(state_json).await
}

pub async fn local_get_mailbox_state(
    account_id: String,
    mailbox: String,
) -> Result<LocalMailboxState, MailJniError> {
    get_local_mailbox_state(account_id, mailbox).await
}

pub async fn account_upsert(request_json: String) -> Result<Value, MailJniError> {
    upsert_account_record(request_json).await
}

pub async fn account_list() -> Result<Vec<StoredAccountRecord>, MailJniError> {
    list_account_records().await
}

pub async fn account_get(account_id: String) -> Result<StoredAccountRecord, MailJniError> {
    get_account_record(account_id).await
}

pub async fn account_delete(account_id: String) -> Result<Value, MailJniError> {
    delete_account_record(account_id).await
}

pub async fn account_credential(account_id: String) -> Result<Value, MailJniError> {
    get_account_credential(account_id).await
}

pub async fn account_update_credential(
    account_id: String,
    credential_json: String,
) -> Result<Value, MailJniError> {
    update_account_credential(account_id, credential_json).await
}

pub async fn crypto_trust_upsert(request_json: String) -> Result<Value, MailJniError> {
    upsert_crypto_trust_record(request_json).await
}

pub async fn crypto_trust_list(
    request_json: String,
) -> Result<Vec<CryptoTrustRecord>, MailJniError> {
    list_crypto_trust_records(request_json).await
}

pub async fn crypto_trust_delete(
    account_id: String,
    record_id: String,
) -> Result<Value, MailJniError> {
    delete_crypto_trust_record(account_id, record_id).await
}

pub async fn crypto_trust_policy_upsert(request_json: String) -> Result<Value, MailJniError> {
    upsert_crypto_trust_policy(request_json).await
}

pub async fn crypto_trust_policy_get(
    account_id: String,
) -> Result<CryptoTrustPolicy, MailJniError> {
    get_crypto_trust_policy(account_id).await
}

pub async fn crypto_trust_anchors_import(
    request_json: String,
) -> Result<Vec<CryptoTrustRecord>, MailJniError> {
    import_crypto_trust_anchors(request_json).await
}

pub async fn sync_store_push() -> Result<StoreSyncStats, MailJniError> {
    store_sync_push().await
}

pub async fn sync_store_pull() -> Result<StoreSyncStats, MailJniError> {
    store_sync_pull().await
}

pub async fn sync_store_checkpoint() -> Result<StoreSyncStats, MailJniError> {
    store_sync_checkpoint().await
}

pub async fn turso_cloud_request(
    config_json: String,
    request_json: String,
) -> Result<Value, MailJniError> {
    execute_turso_cloud_request(config_json, request_json).await
}

pub async fn offline_enqueue_operation(
    request_json: String,
) -> Result<OfflineOperation, MailJniError> {
    let config = runtime_config().lock().await.clone();
    enqueue_offline_operation(request_json, config.effective_max_offline_payload_bytes()).await
}

pub async fn offline_list_operations(
    account_id: String,
    status: Option<OfflineOperationStatus>,
) -> Result<Vec<OfflineOperation>, MailJniError> {
    list_offline_operations(account_id, status).await
}

pub async fn offline_replay_queue(
    session_id: i64,
    account_id: String,
    max_operations: usize,
) -> Result<OfflineReplayResult, MailJniError> {
    if max_operations == 0 {
        return Err(MailJniError::InvalidRequest(
            "maxOperations must be greater than zero".to_string(),
        ));
    }
    // Overlapping replays would both read, and both perform, the same pending
    // operations, so only one replay per account runs at a time.
    let replay_lock = account_replay_lock(&account_id);
    let _replay_guard = replay_lock.lock().await;
    let mut queue = pending_operations(&account_id, usize::MAX).await?;
    let batch = queue.len().min(max_operations);
    let mut attempted = 0usize;
    let mut applied = 0usize;
    let mut conflicted = 0usize;
    let mut failed = 0usize;

    for index in 0..batch {
        let (current, later) = queue.split_at_mut(index + 1);
        let operation = &current[index];
        attempted += 1;
        match replay_operation(session_id, operation, later).await {
            Ok(advances) => {
                mark_operation_applied(operation.id).await?;
                applied += 1;
                if !advances.is_empty() {
                    advance_pending_mod_seqs(&account_id, &advances).await?;
                    for operation in later {
                        advance_base_mod_seq(operation, &advances);
                    }
                }
            }
            Err(ReplayFailure::Conflict(error)) => {
                mark_operation_conflicted(operation.id, error.to_string()).await?;
                conflicted += 1;
            }
            Err(ReplayFailure::Retryable(error)) => {
                mark_operation_retryable(operation.id, error.to_string()).await?;
                break;
            }
            Err(ReplayFailure::Terminal { error, stop }) => {
                mark_operation_failed(operation.id, error.to_string()).await?;
                failed += 1;
                if stop {
                    break;
                }
            }
        }
    }

    let remaining_pending = pending_operation_count(&account_id).await?;
    Ok(OfflineReplayResult {
        account_id,
        attempted,
        applied,
        conflicted,
        failed,
        remaining_pending,
    })
}

fn account_replay_lock(account_id: &str) -> Arc<Mutex<()>> {
    static LOCKS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
    Arc::clone(
        LOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(account_id.to_string())
            .or_default(),
    )
}

enum ReplayFailure {
    /// The mailbox changed since the operation was queued.
    Conflict(MailJniError),
    /// The session or network is unusable; the operation stays queued.
    Retryable(MailJniError),
    /// The operation must not be repeated. `stop` ends the replay as well.
    Terminal { error: MailJniError, stop: bool },
}

impl ReplayFailure {
    /// Classifies a failure from before the operation had any effect.
    fn before_execution(error: MailJniError) -> Self {
        if is_conflict_error(&error) {
            Self::Conflict(error)
        } else if is_connection_error(&error) {
            Self::Retryable(error)
        } else {
            Self::Terminal { error, stop: false }
        }
    }

    fn from_execution(kind: OfflineOperationKind, session_open: bool, error: MailJniError) -> Self {
        let stop = is_connection_error(&error);
        let retryable = match kind {
            // The server may have accepted the message before the connection
            // failed. Only a missing session proves that nothing was sent.
            OfflineOperationKind::Send => matches!(error, MailJniError::NotFound),
            // With an open session, NotFound means there is no Drafts mailbox.
            OfflineOperationKind::SaveDraft if matches!(error, MailJniError::NotFound) => {
                if session_open {
                    return Self::Terminal { error, stop: false };
                }
                true
            }
            _ => stop,
        };
        if retryable {
            Self::Retryable(error)
        } else {
            Self::Terminal { error, stop }
        }
    }
}

fn is_connection_error(error: &MailJniError) -> bool {
    matches!(
        error,
        MailJniError::Network(_) | MailJniError::NotFound | MailJniError::Cancelled
    )
}

fn session_is_open(session_id: i64) -> bool {
    SESSIONS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(&session_id)
}

/// Replays one operation and reports how it advanced the mod-sequence of
/// mailboxes that `later` operations are based on.
async fn replay_operation(
    session_id: i64,
    operation: &OfflineOperation,
    later: &[OfflineOperation],
) -> Result<Vec<ModSeqAdvance>, ReplayFailure> {
    let source_stats = ensure_offline_operation_not_conflicted(session_id, operation)
        .await
        .map_err(ReplayFailure::before_execution)?;

    let mut before = Vec::new();
    for mailbox in mutated_mailboxes(operation) {
        if !later
            .iter()
            .any(|next| next.base_mod_seq.is_some() && next.mailbox == mailbox)
        {
            continue;
        }
        let mod_seq = match &source_stats {
            Some(stats) if mailbox == operation.mailbox => stats.highest_mod_seq,
            _ => {
                mailbox_stats(session_id, mailbox.to_string())
                    .await
                    .map_err(ReplayFailure::before_execution)?
                    .highest_mod_seq
            }
        };
        if let Some(mod_seq) = mod_seq {
            before.push((mailbox, mod_seq));
        }
    }

    OfflineReplay {
        session_id,
        operation,
    }
    .replay()
    .await
    .map_err(|error| {
        ReplayFailure::from_execution(operation.kind, session_is_open(session_id), error)
    })?;

    let mut advances = Vec::new();
    for (mailbox, before) in before {
        // The operation is already applied, so a failed refresh must not fail it.
        match mailbox_stats(session_id, mailbox.to_string()).await {
            Ok(stats) => {
                if let Some(after) = stats.highest_mod_seq.filter(|after| *after != before) {
                    advances.push(ModSeqAdvance {
                        mailbox: mailbox.to_string(),
                        before,
                        after,
                    });
                }
            }
            Err(error) => {
                warn!(session_id, error = %error, "failed to refresh mod-sequence after replay");
            }
        }
    }
    Ok(advances)
}

fn mutated_mailboxes(operation: &OfflineOperation) -> HashSet<&str> {
    match operation.kind {
        OfflineOperationKind::MarkRead
        | OfflineOperationKind::Flag
        | OfflineOperationKind::Delete => HashSet::from([operation.mailbox.as_str()]),
        OfflineOperationKind::Move => std::iter::once(operation.mailbox.as_str())
            .chain(operation.target_mailbox.as_deref())
            .collect(),
        OfflineOperationKind::SaveDraft | OfflineOperationKind::Send => HashSet::new(),
    }
}

struct OfflineReplay<'a> {
    session_id: i64,
    operation: &'a OfflineOperation,
}

impl OfflineReplay<'_> {
    async fn replay(self) -> Result<(), MailJniError> {
        match self.operation.kind {
            OfflineOperationKind::MarkRead => self.mark_read().await?,
            OfflineOperationKind::Flag => self.flag().await?,
            OfflineOperationKind::Move => self.move_messages().await?,
            OfflineOperationKind::Delete => self.delete().await?,
            OfflineOperationKind::SaveDraft => {
                save_draft(self.session_id, self.required_payload("SAVE_DRAFT")?).await?;
            }
            OfflineOperationKind::Send => {
                send_mail(self.session_id, self.required_payload("SEND")?).await?;
            }
        }
        Ok(())
    }

    async fn mark_read(&self) -> Result<(), MailJniError> {
        mark_read(
            self.session_id,
            self.uid_json("MARK_READ")?,
            self.operation.enabled.unwrap_or(true),
        )
        .await
        .map(|_| ())
    }

    async fn flag(&self) -> Result<(), MailJniError> {
        let flag =
            self.operation.flag.clone().ok_or_else(|| {
                MailJniError::InvalidRequest("offline FLAG missing flag".to_string())
            })?;
        flag_messages(
            self.session_id,
            self.uid_json("FLAG")?,
            flag,
            self.operation.enabled.unwrap_or(true),
        )
        .await
        .map(|_| ())
    }

    async fn move_messages(&self) -> Result<(), MailJniError> {
        let target_mailbox = self.operation.target_mailbox.clone().ok_or_else(|| {
            MailJniError::InvalidRequest("offline MOVE missing targetMailbox".to_string())
        })?;
        move_messages(self.session_id, self.uid_json("MOVE")?, target_mailbox)
            .await
            .map(|_| ())
    }

    async fn delete(&self) -> Result<(), MailJniError> {
        delete_messages(
            self.session_id,
            self.uid_json("DELETE")?,
            self.operation.expunge,
        )
        .await
        .map(|_| ())
    }

    fn uid_json(&self, operation_name: &str) -> Result<String, MailJniError> {
        let uid_set = self.operation.uid_set.as_deref().ok_or_else(|| {
            MailJniError::InvalidRequest(format!("offline {operation_name} missing uidSet"))
        })?;
        Ok(json!({
            "mailbox": self.operation.mailbox,
            "uidSet": uid_set
        })
        .to_string())
    }

    fn required_payload(&self, operation_name: &str) -> Result<String, MailJniError> {
        self.operation.payload_json.clone().ok_or_else(|| {
            MailJniError::InvalidRequest(format!("offline {operation_name} missing payloadJson"))
        })
    }
}

async fn ensure_offline_operation_not_conflicted(
    session_id: i64,
    operation: &OfflineOperation,
) -> Result<Option<MailboxStats>, MailJniError> {
    if operation.base_uid_validity.is_none() && operation.base_mod_seq.is_none() {
        return Ok(None);
    }
    let stats = mailbox_stats(session_id, operation.mailbox.clone()).await?;
    if operation.base_uid_validity.is_some()
        && stats.uid_validity.is_some()
        && operation.base_uid_validity != stats.uid_validity
    {
        return Err(offline_conflict("UIDVALIDITY changed before replay"));
    }
    if operation.base_mod_seq.is_some()
        && stats.highest_mod_seq.is_some()
        && operation.base_mod_seq != stats.highest_mod_seq
    {
        return Err(offline_conflict(
            "mailbox mod-sequence changed before replay",
        ));
    }
    Ok(Some(stats))
}

fn offline_conflict(message: &str) -> MailJniError {
    MailJniError::InvalidRequest(format!("offline conflict: {message}"))
}

fn is_conflict_error(error: &MailJniError) -> bool {
    matches!(error, MailJniError::InvalidRequest(message) if message.starts_with("offline conflict:"))
}

#[cfg(test)]
mod tests;
