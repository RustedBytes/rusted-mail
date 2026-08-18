//! Storage, account, trust, synchronization, and offline-operation façade.

use super::{
    CryptoTrustPolicy, CryptoTrustRecord, LocalMailboxState, LocalMessageRecord, MailJniError,
    OfflineOperation, OfflineOperationKind, OfflineOperationStatus, OfflineReplayResult,
    StoreSyncStats, StoredAccountRecord, Value, delete_account_record, delete_crypto_trust_record,
    delete_local_message, delete_messages, enqueue_offline_operation, execute_turso_cloud_request,
    flag_messages, get_account_credential, get_account_record, get_crypto_trust_policy,
    get_local_mailbox_state, get_local_message, import_crypto_trust_anchors, json,
    list_account_records, list_crypto_trust_records, list_offline_operations, mailbox_stats,
    mark_operation_applied, mark_operation_conflicted, mark_operation_failed, mark_read,
    move_messages, pending_operation_count, pending_operations, runtime_config, save_draft,
    save_local_mailbox_state_json, search_local_messages, send_mail, store_sync_checkpoint,
    store_sync_pull, store_sync_push, update_account_credential, upsert_account_record,
    upsert_crypto_trust_policy, upsert_crypto_trust_record, upsert_local_messages,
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
    let operations = pending_operations(&account_id, max_operations).await?;
    let attempted = operations.len();
    let mut applied = 0usize;
    let mut conflicted = 0usize;
    let mut failed = 0usize;

    for operation in operations {
        match replay_operation(session_id, &operation).await {
            Ok(()) => {
                mark_operation_applied(operation.id).await?;
                applied += 1;
            }
            Err(error) if is_conflict_error(&error) => {
                mark_operation_conflicted(operation.id, error.to_string()).await?;
                conflicted += 1;
            }
            Err(error) => {
                mark_operation_failed(operation.id, error.to_string()).await?;
                failed += 1;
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

async fn replay_operation(
    session_id: i64,
    operation: &OfflineOperation,
) -> Result<(), MailJniError> {
    ensure_offline_operation_not_conflicted(session_id, operation).await?;
    OfflineReplay {
        session_id,
        operation,
    }
    .replay()
    .await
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
) -> Result<(), MailJniError> {
    if operation.base_uid_validity.is_none() && operation.base_mod_seq.is_none() {
        return Ok(());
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
    Ok(())
}

fn offline_conflict(message: &str) -> MailJniError {
    MailJniError::InvalidRequest(format!("offline conflict: {message}"))
}

fn is_conflict_error(error: &MailJniError) -> bool {
    matches!(error, MailJniError::InvalidRequest(message) if message.starts_with("offline conflict:"))
}
