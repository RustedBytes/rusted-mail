//! Offline operation queueing, status transitions, and local projection.

use std::collections::HashSet;

use super::{
    LocalMailboxState, LocalMessageRecord, MailJniError, NEXT_OPERATION_ID, OfflineOperation,
    OfflineOperationKind, OfflineOperationRequest, OfflineOperationStatus, Ordering, StoreSnapshot,
    active_store, expand_uid_set_values, now_ms, update_locked_snapshot, with_locked_snapshot,
};

pub(crate) async fn enqueue_offline_operation(
    request_json: String,
    max_payload_bytes: usize,
) -> Result<OfflineOperation, MailJniError> {
    let request: OfflineOperationRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_offline_request(&request, max_payload_bytes)?;

    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        let now = now_ms();
        let operation = OfflineOperation {
            id: next_operation_id(snapshot),
            account_id: request.account_id,
            kind: request.kind,
            mailbox: request.mailbox,
            uid_set: request.uid_set,
            target_mailbox: request.target_mailbox,
            flag: request.flag,
            enabled: request.enabled,
            expunge: request.expunge,
            payload_json: request.payload_json,
            base_uid_validity: request.base_uid_validity,
            base_mod_seq: request.base_mod_seq,
            status: OfflineOperationStatus::Pending,
            attempts: 0,
            last_error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        apply_local_projection(snapshot, &operation);
        snapshot.operations.push(operation.clone());
        Ok(operation)
    })
    .await
}

pub(crate) async fn list_offline_operations(
    account_id: String,
    status: Option<OfflineOperationStatus>,
) -> Result<Vec<OfflineOperation>, MailJniError> {
    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        let mut operations: Vec<_> = snapshot
            .operations
            .into_iter()
            .filter(|operation| operation.account_id == account_id)
            .filter(|operation| status.is_none_or(|status| operation.status == status))
            .collect();
        operations.sort_by_key(|operation| operation.id);
        Ok(operations)
    })
    .await
}

pub(crate) async fn pending_operations(
    account_id: &str,
    max_operations: usize,
) -> Result<Vec<OfflineOperation>, MailJniError> {
    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        let mut operations: Vec<_> = snapshot
            .operations
            .into_iter()
            .filter(|operation| {
                operation.account_id == account_id
                    && operation.status == OfflineOperationStatus::Pending
            })
            .collect();
        operations.sort_by_key(|operation| operation.id);
        Ok(operations.into_iter().take(max_operations).collect())
    })
    .await
}

pub(crate) async fn pending_operation_count(account_id: &str) -> Result<usize, MailJniError> {
    Ok(list_offline_operations(
        account_id.to_string(),
        Some(OfflineOperationStatus::Pending),
    )
    .await?
    .len())
}

pub(crate) async fn mark_operation_applied(id: i64) -> Result<(), MailJniError> {
    update_operation(id, OfflineOperationStatus::Applied, None).await
}

/// Records a recoverable replay failure while leaving the operation queued.
pub(crate) async fn mark_operation_retryable(id: i64, error: String) -> Result<(), MailJniError> {
    update_operation(id, OfflineOperationStatus::Pending, Some(error)).await
}

/// A mailbox mod-sequence advanced by replaying one of our own operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModSeqAdvance {
    pub(crate) mailbox: String,
    pub(crate) before: u64,
    pub(crate) after: u64,
}

/// Moves pending operations based on `before` to `after`, so that replaying one
/// queued operation does not make its successors look conflicted.
pub(crate) async fn advance_pending_mod_seqs(
    account_id: &str,
    advances: &[ModSeqAdvance],
) -> Result<(), MailJniError> {
    let backend = active_store().await?;
    update_locked_snapshot(&backend, |snapshot| {
        for operation in snapshot.operations.iter_mut().filter(|operation| {
            operation.account_id == account_id
                && operation.status == OfflineOperationStatus::Pending
        }) {
            advance_base_mod_seq(operation, advances);
        }
        Ok(())
    })
    .await
}

pub(crate) fn advance_base_mod_seq(operation: &mut OfflineOperation, advances: &[ModSeqAdvance]) {
    if let Some(advance) = advances.iter().find(|advance| {
        advance.mailbox == operation.mailbox && operation.base_mod_seq == Some(advance.before)
    }) {
        operation.base_mod_seq = Some(advance.after);
    }
}

pub(crate) async fn mark_operation_conflicted(id: i64, error: String) -> Result<(), MailJniError> {
    update_operation(id, OfflineOperationStatus::Conflicted, Some(error)).await
}

pub(crate) async fn mark_operation_failed(id: i64, error: String) -> Result<(), MailJniError> {
    update_operation(id, OfflineOperationStatus::Failed, Some(error)).await
}

async fn update_operation(
    id: i64,
    status: OfflineOperationStatus,
    error: Option<String>,
) -> Result<(), MailJniError> {
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        let operation = snapshot
            .operations
            .iter_mut()
            .find(|operation| operation.id == id)
            .ok_or(MailJniError::NotFound)?;
        operation.status = status;
        operation.last_error = error;
        operation.attempts = operation.attempts.saturating_add(1);
        operation.updated_at_ms = now_ms();
        Ok(())
    })
    .await
}

pub(super) fn apply_local_projection(snapshot: &mut StoreSnapshot, operation: &OfflineOperation) {
    match operation.kind {
        OfflineOperationKind::MarkRead => {
            let Some(uid_set) = &operation.uid_set else {
                return;
            };
            let read = operation.enabled.unwrap_or(true);
            for message in matching_uid_set(snapshot, operation, uid_set) {
                set_flag(message, "\\Seen", read);
            }
        }
        OfflineOperationKind::Flag => {
            let (Some(uid_set), Some(flag), Some(enabled)) =
                (&operation.uid_set, &operation.flag, operation.enabled)
            else {
                return;
            };
            for message in matching_uid_set(snapshot, operation, uid_set) {
                set_flag(message, flag, enabled);
            }
        }
        OfflineOperationKind::Move => {
            let (Some(uid_set), Some(target)) = (&operation.uid_set, &operation.target_mailbox)
            else {
                return;
            };
            if *target == operation.mailbox {
                return;
            }
            // The server assigns a new UID on MOVE. Until the target is synced, the
            // old UID must not shadow a different message already cached there.
            let occupied: HashSet<u32> = snapshot
                .messages
                .iter()
                .filter(|message| {
                    message.account_id == operation.account_id && message.mailbox == *target
                })
                .map(|message| message.uid)
                .collect();
            let mut collided = HashSet::new();
            for message in matching_uid_set(snapshot, operation, uid_set) {
                if occupied.contains(&message.uid) {
                    collided.insert(message.uid);
                } else {
                    message.mailbox.clone_from(target);
                    message.updated_at_ms = now_ms();
                }
            }
            snapshot.messages.retain(|message| {
                message.account_id != operation.account_id
                    || message.mailbox != operation.mailbox
                    || !collided.contains(&message.uid)
            });
        }
        OfflineOperationKind::Delete => {
            let Some(uid_set) = &operation.uid_set else {
                return;
            };
            for message in matching_uid_set(snapshot, operation, uid_set) {
                set_flag(message, "\\Deleted", true);
            }
        }
        OfflineOperationKind::SaveDraft | OfflineOperationKind::Send => {}
    }
}

fn matching_uid_set<'a>(
    snapshot: &'a mut StoreSnapshot,
    operation: &OfflineOperation,
    uid_set: &str,
) -> Vec<&'a mut LocalMessageRecord> {
    let Ok(uids) = expand_uid_set_values(uid_set) else {
        return Vec::new();
    };
    snapshot
        .messages
        .iter_mut()
        .filter(|message| {
            message.account_id == operation.account_id
                && message.mailbox == operation.mailbox
                && uids.contains(&message.uid)
        })
        .collect()
}

pub(super) fn set_flag(message: &mut LocalMessageRecord, flag: &str, enabled: bool) {
    let canonical = canonical_flag(flag);
    if enabled && !message.flags.iter().any(|existing| existing == &canonical) {
        message.flags.push(canonical.clone());
    } else if !enabled {
        message.flags.retain(|existing| existing != &canonical);
    }
    match canonical.to_ascii_lowercase().as_str() {
        "\\seen" => message.seen = enabled,
        "\\answered" => message.answered = enabled,
        "\\flagged" => message.flagged = enabled,
        "\\deleted" => message.deleted = enabled,
        "\\draft" => message.draft = enabled,
        _ => {}
    }
    message.updated_at_ms = now_ms();
}

pub(super) fn canonical_flag(flag: &str) -> String {
    match flag.trim().to_ascii_lowercase().as_str() {
        "seen" | "\\seen" => "\\Seen".to_string(),
        "answered" | "\\answered" => "\\Answered".to_string(),
        "flagged" | "\\flagged" => "\\Flagged".to_string(),
        "deleted" | "\\deleted" => "\\Deleted".to_string(),
        "draft" | "\\draft" => "\\Draft".to_string(),
        other => other.to_string(),
    }
}

pub(super) fn validate_local_message(message: &LocalMessageRecord) -> Result<(), MailJniError> {
    if message.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    if message.mailbox.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "mailbox must not be empty".to_string(),
        ));
    }
    if message.uid == 0 {
        return Err(MailJniError::InvalidRequest(
            "uid must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_mailbox_state(state: &LocalMailboxState) -> Result<(), MailJniError> {
    if state.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    if state.mailbox.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "mailbox must not be empty".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_offline_request(
    request: &OfflineOperationRequest,
    max_payload_bytes: usize,
) -> Result<(), MailJniError> {
    if request.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    match request.kind {
        OfflineOperationKind::MarkRead => {
            require_uid_set(request)?;
            if request.enabled.is_none() {
                return Err(MailJniError::InvalidRequest(
                    "enabled is required for MARK_READ".to_string(),
                ));
            }
        }
        OfflineOperationKind::Flag => {
            require_uid_set(request)?;
            if request.flag.as_deref().is_none_or(str::is_empty) {
                return Err(MailJniError::InvalidRequest(
                    "flag is required for FLAG".to_string(),
                ));
            }
            if request.enabled.is_none() {
                return Err(MailJniError::InvalidRequest(
                    "enabled is required for FLAG".to_string(),
                ));
            }
        }
        OfflineOperationKind::Move => {
            require_uid_set(request)?;
            if request.target_mailbox.as_deref().is_none_or(str::is_empty) {
                return Err(MailJniError::InvalidRequest(
                    "targetMailbox is required for MOVE".to_string(),
                ));
            }
        }
        OfflineOperationKind::Delete => {
            require_uid_set(request)?;
        }
        OfflineOperationKind::SaveDraft | OfflineOperationKind::Send => {
            let payload = request.payload_json.as_deref().ok_or_else(|| {
                MailJniError::InvalidRequest(
                    "payloadJson is required for SAVE_DRAFT and SEND".to_string(),
                )
            })?;
            if payload.is_empty() {
                return Err(MailJniError::InvalidRequest(
                    "payloadJson is required for SAVE_DRAFT and SEND".to_string(),
                ));
            }
            if payload.len() > max_payload_bytes {
                return Err(MailJniError::InvalidRequest(format!(
                    "payloadJson exceeds limits.maxOfflinePayloadBytes ({max_payload_bytes})"
                )));
            }
        }
    }
    Ok(())
}

fn require_uid_set(request: &OfflineOperationRequest) -> Result<(), MailJniError> {
    let uid_set = request.uid_set.as_deref().ok_or_else(|| {
        MailJniError::InvalidRequest("uidSet is required for this offline operation".to_string())
    })?;
    if uid_set.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "uidSet is required for this offline operation".to_string(),
        ));
    }
    expand_uid_set_values(uid_set).map(|_| ())
}

/// Allocates an ID above every stored operation, including ones that arrived
/// through store synchronization. Callers hold the store lock.
fn next_operation_id(snapshot: &StoreSnapshot) -> i64 {
    let id = snapshot
        .operations
        .iter()
        .map(|operation| operation.id.saturating_add(1))
        .max()
        .unwrap_or(1)
        .max(NEXT_OPERATION_ID.load(Ordering::Relaxed));
    NEXT_OPERATION_ID.store(id.saturating_add(1), Ordering::Relaxed);
    id
}
