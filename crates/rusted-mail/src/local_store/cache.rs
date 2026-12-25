//! Local message cache, mailbox state, search, and merge behavior.

use super::{
    LOCAL_STORE, LocalMailboxState, LocalMessageRecord, LocalMessageUpsertRequest,
    LocalSearchRequest, MailJniError, MessageBody, MessageSummary, StoreSnapshot, Value,
    active_store, json, now_ms, update_locked_snapshot, validate_local_message,
    validate_mailbox_state, warn, with_locked_snapshot,
};

pub(super) fn local_search_text(message: &LocalMessageRecord) -> String {
    let mut haystack = String::new();
    push_optional(&mut haystack, message.subject.as_deref());
    push_optional(&mut haystack, message.from.as_deref());
    push_values(&mut haystack, &message.to);
    push_values(&mut haystack, &message.cc);
    push_optional(&mut haystack, message.preview.as_deref());
    push_optional(&mut haystack, message.text.as_deref());
    push_optional(&mut haystack, message.html.as_deref());
    push_values(&mut haystack, &message.flags);
    haystack
}

pub(crate) async fn upsert_local_messages(
    request_json: String,
    max_messages: usize,
) -> Result<Value, MailJniError> {
    let request: LocalMessageUpsertRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if request.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    if request.messages.len() > max_messages {
        return Err(MailJniError::InvalidRequest(format!(
            "messages length exceeds limits.maxLocalUpsertMessages ({max_messages})"
        )));
    }

    let backend = active_store().await?;
    let count = update_locked_snapshot(&backend, move |snapshot| {
        let mut count = 0usize;
        for mut message in request.messages {
            if message.account_id.trim().is_empty() {
                message.account_id.clone_from(&request.account_id);
            }
            validate_local_message(&message)?;
            message.updated_at_ms = now_ms();
            upsert_message(snapshot, message);
            count += 1;
        }
        Ok(count)
    })
    .await?;
    Ok(json!({ "upserted": count }))
}

pub(crate) async fn search_local_messages(
    request_json: String,
    default_limit: usize,
    max_limit: usize,
) -> Result<Vec<LocalMessageRecord>, MailJniError> {
    let request: LocalSearchRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if request.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }

    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        let query = normalized_terms(&request.query);
        let mut matches: Vec<_> = snapshot
            .messages
            .into_iter()
            .filter(|message| message.account_id == request.account_id)
            .filter(|message| {
                request
                    .mailbox
                    .as_ref()
                    .is_none_or(|mailbox| &message.mailbox == mailbox)
            })
            .filter(|message| request.include_deleted || !message.deleted)
            .filter(|message| query.is_empty() || message_matches_terms(message, &query))
            .collect();
        matches.sort_by(|left, right| {
            right
                .date
                .cmp(&left.date)
                .then_with(|| right.internal_date.cmp(&left.internal_date))
                .then_with(|| right.uid.cmp(&left.uid))
        });

        let offset = request.offset.min(matches.len());
        let limit = request.limit.unwrap_or(default_limit).min(max_limit);
        Ok(matches.into_iter().skip(offset).take(limit).collect())
    })
    .await
}

pub(crate) async fn get_local_message(
    account_id: String,
    mailbox: String,
    uid: u32,
) -> Result<LocalMessageRecord, MailJniError> {
    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        snapshot
            .messages
            .into_iter()
            .find(|message| {
                message.account_id == account_id && message.mailbox == mailbox && message.uid == uid
            })
            .ok_or(MailJniError::NotFound)
    })
    .await
}

pub(crate) async fn delete_local_message(
    account_id: String,
    mailbox: String,
    uid: u32,
) -> Result<Value, MailJniError> {
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        let before = snapshot.messages.len();
        snapshot.messages.retain(|message| {
            !(message.account_id == account_id && message.mailbox == mailbox && message.uid == uid)
        });
        Ok(json!({ "deleted": before != snapshot.messages.len() }))
    })
    .await
}

pub(crate) async fn save_local_mailbox_state_json(
    state_json: String,
) -> Result<Value, MailJniError> {
    let mut state: LocalMailboxState = serde_json::from_str(&state_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_mailbox_state(&state)?;
    state.updated_at_ms = now_ms();
    save_local_mailbox_state(state).await?;
    Ok(json!({}))
}

pub(crate) async fn save_local_mailbox_state(
    mut state: LocalMailboxState,
) -> Result<(), MailJniError> {
    validate_mailbox_state(&state)?;
    state.updated_at_ms = now_ms();
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        if let Some(existing) = snapshot.mailbox_states.iter_mut().find(|existing| {
            existing.account_id == state.account_id && existing.mailbox == state.mailbox
        }) {
            // RFC 3501 section 2.3.1.1: a new UIDVALIDITY invalidates every cached UID.
            if let (Some(previous), Some(current)) = (existing.uid_validity, state.uid_validity)
                && previous != current
            {
                snapshot.messages.retain(|message| {
                    message.account_id != state.account_id
                        || message.mailbox != state.mailbox
                        || message.uid_validity == Some(current)
                });
            }
            *existing = state;
        } else {
            snapshot.mailbox_states.push(state);
        }
        Ok(())
    })
    .await
}

pub(crate) async fn get_local_mailbox_state(
    account_id: String,
    mailbox: String,
) -> Result<LocalMailboxState, MailJniError> {
    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        snapshot
            .mailbox_states
            .into_iter()
            .find(|state| state.account_id == account_id && state.mailbox == mailbox)
            .ok_or(MailJniError::NotFound)
    })
    .await
}

pub(crate) async fn cache_summaries(account_id: &str, mailbox: &str, summaries: &[MessageSummary]) {
    let Some(backend) = LOCAL_STORE.lock().await.clone() else {
        return;
    };
    let result = update_locked_snapshot(&backend, |snapshot| {
        let uid_validity = known_uid_validity(snapshot, account_id, mailbox);
        for summary in summaries {
            let Some(uid) = summary.uid else {
                continue;
            };
            let mut existing = record_to_update(snapshot, account_id, mailbox, uid, uid_validity);
            merge_summary(&mut existing, summary);
            existing.updated_at_ms = now_ms();
            upsert_message(snapshot, existing);
        }
        Ok(())
    })
    .await;
    if let Err(error) = result {
        warn!(error = %error, "failed to cache message summaries");
    }
}

pub(crate) async fn cache_body(account_id: &str, mailbox: &str, body: &MessageBody) {
    let Some(backend) = LOCAL_STORE.lock().await.clone() else {
        return;
    };
    let result = update_locked_snapshot(&backend, |snapshot| {
        let uid_validity = known_uid_validity(snapshot, account_id, mailbox);
        let mut existing = record_to_update(snapshot, account_id, mailbox, body.uid, uid_validity);
        merge_body(&mut existing, body);
        existing.updated_at_ms = now_ms();
        upsert_message(snapshot, existing);
        Ok(())
    })
    .await;
    if let Err(error) = result {
        warn!(error = %error, "failed to cache message body");
    }
}

fn known_uid_validity(snapshot: &StoreSnapshot, account_id: &str, mailbox: &str) -> Option<u64> {
    snapshot
        .mailbox_states
        .iter()
        .find(|state| state.account_id == account_id && state.mailbox == mailbox)
        .and_then(|state| state.uid_validity)
}

/// Returns the cached record to merge into, or an empty one when nothing is
/// cached or the cached UID belongs to a different UIDVALIDITY.
fn record_to_update(
    snapshot: &StoreSnapshot,
    account_id: &str,
    mailbox: &str,
    uid: u32,
    uid_validity: Option<u64>,
) -> LocalMessageRecord {
    let mut record = snapshot
        .messages
        .iter()
        .find(|message| {
            message.account_id == account_id && message.mailbox == mailbox && message.uid == uid
        })
        .filter(|message| {
            uid_validity.is_none()
                || message.uid_validity.is_none()
                || message.uid_validity == uid_validity
        })
        .cloned()
        .unwrap_or_else(|| empty_record(account_id, mailbox, uid));
    record.uid_validity = uid_validity.or(record.uid_validity);
    record
}

fn upsert_message(snapshot: &mut StoreSnapshot, message: LocalMessageRecord) {
    if let Some(existing) = snapshot.messages.iter_mut().find(|existing| {
        existing.account_id == message.account_id
            && existing.mailbox == message.mailbox
            && existing.uid == message.uid
    }) {
        *existing = message;
    } else {
        snapshot.messages.push(message);
    }
}

pub(super) fn empty_record(account_id: &str, mailbox: &str, uid: u32) -> LocalMessageRecord {
    LocalMessageRecord {
        account_id: account_id.to_string(),
        mailbox: mailbox.to_string(),
        uid,
        uid_validity: None,
        mod_seq: None,
        flags: Vec::new(),
        seen: false,
        answered: false,
        flagged: false,
        deleted: false,
        draft: false,
        size: None,
        internal_date: None,
        subject: None,
        from: None,
        to: Vec::new(),
        cc: Vec::new(),
        reply_to: Vec::new(),
        message_id: None,
        headers: Vec::new(),
        list_unsubscribe: Vec::new(),
        list_unsubscribe_post: None,
        date: None,
        preview: None,
        text: None,
        html: None,
        attachment_count: 0,
        updated_at_ms: now_ms(),
    }
}

pub(super) fn merge_summary(record: &mut LocalMessageRecord, summary: &MessageSummary) {
    record.flags.clone_from(&summary.flags);
    record.seen = summary.seen;
    record.answered = summary.answered;
    record.flagged = summary.flagged;
    record.deleted = summary.deleted;
    record.draft = summary.draft;
    record.size = summary.size;
    record.internal_date.clone_from(&summary.internal_date);
    record.subject.clone_from(&summary.subject);
    record.from.clone_from(&summary.from);
    record.to.clone_from(&summary.to);
    record.cc.clone_from(&summary.cc);
    record.reply_to.clone_from(&summary.reply_to);
    record.message_id.clone_from(&summary.message_id);
    record.headers.clone_from(&summary.headers);
    record
        .list_unsubscribe
        .clone_from(&summary.list_unsubscribe);
    record
        .list_unsubscribe_post
        .clone_from(&summary.list_unsubscribe_post);
    record.date.clone_from(&summary.date);
    record.preview.clone_from(&summary.preview);
    record.attachment_count = summary.attachment_count;
}

pub(super) fn merge_body(record: &mut LocalMessageRecord, body: &MessageBody) {
    record.subject.clone_from(&body.subject);
    record.from.clone_from(&body.from);
    record.to.clone_from(&body.to);
    record.cc.clone_from(&body.cc);
    record.reply_to.clone_from(&body.reply_to);
    record.message_id.clone_from(&body.message_id);
    record.headers.clone_from(&body.headers);
    record.list_unsubscribe.clone_from(&body.list_unsubscribe);
    record
        .list_unsubscribe_post
        .clone_from(&body.list_unsubscribe_post);
    record.date.clone_from(&body.date);
    record.text.clone_from(&body.text);
    record.html.clone_from(&body.html);
    record.attachment_count = body.attachments.len();
}

pub(super) fn normalized_terms(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .filter(|term| !term.is_empty())
        .collect()
}

pub(super) fn message_matches_terms(message: &LocalMessageRecord, terms: &[String]) -> bool {
    let mut haystack = String::new();
    push_optional(&mut haystack, message.subject.as_deref());
    push_optional(&mut haystack, message.from.as_deref());
    push_values(&mut haystack, &message.to);
    push_values(&mut haystack, &message.cc);
    push_optional(&mut haystack, message.preview.as_deref());
    push_optional(&mut haystack, message.text.as_deref());
    push_optional(&mut haystack, message.html.as_deref());
    push_values(&mut haystack, &message.flags);
    let haystack = haystack.to_ascii_lowercase();
    terms.iter().all(|term| haystack.contains(term))
}

fn push_optional(target: &mut String, value: Option<&str>) {
    if let Some(value) = value {
        target.push(' ');
        target.push_str(value);
    }
}

fn push_values(target: &mut String, values: &[String]) {
    for value in values {
        target.push(' ');
        target.push_str(value);
    }
}
