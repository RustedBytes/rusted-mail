//! Incremental mailbox synchronization and QRESYNC handling.

use super::{
    AuthSession, BTreeSet, ClientError, ImapState, LocalMailboxState, MAX_EXPANDED_UID_SET_VALUES,
    MailJniError, MailSession, MailboxStats, SelectedSession, SyncRequest, SyncResult,
    authenticated_mut, debug, ensure_authenticated, info, map_imap_error, parse_mailbox_status,
    reconnect_locked, runtime_config, save_local_mailbox_state, select_mailbox_locked,
    selected_mut, should_retry_read_error, uid_set_difference, validate_mailbox_name,
    validate_uid_set, warn, with_session,
};

pub async fn sync_mailbox(
    session_id: i64,
    request_json: String,
) -> Result<SyncResult, MailJniError> {
    let request: SyncRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_mailbox_name(&request.mailbox)?;
    if !request.known_uid_set.is_empty() {
        validate_uid_set(&request.known_uid_set)?;
    }

    with_session(session_id, |session| async move {
        debug!(
            session_id,
            mailbox = %request.mailbox,
            has_uid_validity = request.known_uid_validity.is_some(),
            has_last_uid = request.last_uid.is_some(),
            has_last_mod_seq = request.last_mod_seq.is_some(),
            has_known_uid_set = !request.known_uid_set.is_empty(),
            "syncing mailbox"
        );
        let mut locked = session.lock().await;
        let mut retried = false;
        let mut allow_qresync = true;
        let sync = loop {
            let result = sync_mailbox_locked(&mut locked, &request, allow_qresync).await;
            match result {
                Ok(SyncMailboxAttempt::Complete(sync)) => break sync,
                Ok(SyncMailboxAttempt::RetryLegacyAfterReconnect) => {
                    allow_qresync = false;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        cache_mailbox_sync_state(session_id, &locked.account.email, &sync).await;
        info!(
            session_id,
            mailbox = %sync.mailbox,
            requires_full_resync = sync.requires_full_resync,
            new_count = sync.new_uids.len(),
            changed_count = sync.changed_uids.len(),
            vanished_count = sync.vanished_uids.len(),
            "mailbox sync completed"
        );
        Ok(sync)
    })
    .await
}

pub(super) enum SyncMailboxAttempt {
    Complete(SyncResult),
    RetryLegacyAfterReconnect,
}

pub(super) async fn sync_mailbox_locked(
    session: &mut MailSession,
    request: &SyncRequest,
    allow_qresync: bool,
) -> Result<SyncMailboxAttempt, MailJniError> {
    ensure_authenticated(session).await?;
    let auth = authenticated_mut(session)?;
    let status_items = sync_status_items(auth);
    let status_raw = auth
        .status(&request.mailbox, status_items)
        .await
        .map_err(map_imap_error)?;
    let stats = parse_mailbox_status(&status_raw, &request.mailbox);
    if request.known_uid_validity.is_some() && stats.uid_validity.is_none() {
        // Without it, cached UIDs could silently refer to other messages.
        return Err(MailJniError::Server(
            "server did not report UIDVALIDITY".to_string(),
        ));
    }
    if requires_uid_validity_resync(request, &stats) {
        return Ok(SyncMailboxAttempt::Complete(sync_result_from_stats(
            stats,
            true,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )));
    }

    if allow_qresync && can_try_qresync(session, request) {
        match sync_mailbox_qresync(session, request, stats.clone()).await? {
            Some(sync) => return Ok(SyncMailboxAttempt::Complete(sync)),
            None => return Ok(SyncMailboxAttempt::RetryLegacyAfterReconnect),
        }
    }

    select_mailbox_locked(session, &request.mailbox, true).await?;
    let selected = selected_mut(session)?;
    let new_uids = sync_new_uids(selected, request.last_uid).await?;
    let changed_uids = sync_changed_uids(selected, request.last_mod_seq).await?;
    let vanished_uids = sync_vanished_uids(selected, &request.known_uid_set).await?;
    Ok(SyncMailboxAttempt::Complete(sync_result_from_stats(
        stats,
        false,
        new_uids,
        changed_uids,
        vanished_uids,
    )))
}

fn sync_status_items(session: &AuthSession) -> &'static [&'static str] {
    if session.capabilities.condstore {
        &["UIDNEXT", "UIDVALIDITY", "HIGHESTMODSEQ"]
    } else {
        &["UIDNEXT", "UIDVALIDITY"]
    }
}

fn can_try_qresync(session: &MailSession, request: &SyncRequest) -> bool {
    request.known_uid_validity.is_some()
        && request.last_mod_seq.is_some()
        && matches!(
            &session.imap,
            ImapState::Authenticated(auth) if auth.capabilities.enable && auth.capabilities.qresync
        )
}

async fn sync_mailbox_qresync(
    session: &mut MailSession,
    request: &SyncRequest,
    mut stats: MailboxStats,
) -> Result<Option<SyncResult>, MailJniError> {
    let uid_validity = request
        .known_uid_validity
        .expect("QRESYNC requires known UIDVALIDITY");
    let last_mod_seq = request.last_mod_seq.expect("QRESYNC requires last MODSEQ");

    if !session.qresync_enabled {
        let auth = authenticated_mut(session)?;
        match auth.enable_qresync().await {
            Ok(()) => {
                session.qresync_enabled = true;
                debug!(mailbox = %request.mailbox, "QRESYNC enabled for IMAP session");
            }
            Err(ClientError::CommandFailed(error)) => {
                warn!(error = %error, "ENABLE QRESYNC rejected; falling back to legacy sync");
                return Ok(None);
            }
            Err(error) => return Err(map_imap_error(error)),
        }
    }

    let imap = std::mem::replace(&mut session.imap, ImapState::Disconnected);
    let ImapState::Authenticated(auth) = imap else {
        return Err(MailJniError::NotFound);
    };
    let known_uid_set = qresync_known_uid_set(&request.known_uid_set);
    let qresync = match auth
        .examine_qresync(&request.mailbox, uid_validity, last_mod_seq, &known_uid_set)
        .await
    {
        Ok((selected, frames)) => {
            session.imap = ImapState::Selected {
                mailbox: request.mailbox.clone(),
                read_only: true,
                session: selected,
            };
            parse_qresync_frames(&frames)
        }
        Err(ClientError::CommandFailed(error)) => {
            warn!(error = %error, "QRESYNC EXAMINE rejected; reconnecting for legacy sync");
            session.qresync_enabled = false;
            return Ok(None);
        }
        Err(error) => return Err(map_imap_error(error)),
    };

    if qresync.vanished_overflow {
        warn!(mailbox = %request.mailbox, "too many vanished UIDs; requesting full resync");
        return Ok(Some(sync_result_from_stats(
            stats,
            true,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )));
    }

    stats.highest_mod_seq = max_optional_u64(stats.highest_mod_seq, qresync.highest_mod_seq);
    let selected = selected_mut(session)?;
    let searched_new_uids = sync_new_uids(selected, request.last_uid).await?;
    let (qresync_new_uids, qresync_changed_uids) =
        classify_qresync_fetch_uids(&qresync.fetched_uids, request.last_uid);

    Ok(Some(sync_result_from_stats(
        stats,
        false,
        union_sorted_u32(&searched_new_uids, &qresync_new_uids),
        qresync_changed_uids,
        qresync.vanished_uids,
    )))
}

#[derive(Debug, Default)]
pub(super) struct QresyncFrames {
    pub(super) fetched_uids: Vec<u32>,
    pub(super) vanished_uids: Vec<u32>,
    pub(super) highest_mod_seq: Option<u64>,
    /// The server reported more vanished UIDs than are worth expanding.
    pub(super) vanished_overflow: bool,
}

pub(super) fn parse_qresync_frames(frames: &[Vec<u8>]) -> QresyncFrames {
    let mut parsed = QresyncFrames::default();
    let mut fetched = BTreeSet::new();
    let mut vanished = BTreeSet::new();
    for frame in frames {
        let line = String::from_utf8_lossy(frame);
        if let Some(uid) = parse_qresync_fetch_uid(&line) {
            fetched.insert(uid);
        }
        parsed.vanished_overflow |= !collect_vanished_uids(&line, &mut vanished);
        parsed.highest_mod_seq =
            max_optional_u64(parsed.highest_mod_seq, parse_highest_mod_seq(&line));
    }
    parsed.fetched_uids = fetched.into_iter().collect();
    parsed.vanished_uids = vanished.into_iter().collect();
    parsed
}

fn parse_qresync_fetch_uid(line: &str) -> Option<u32> {
    let upper = line.to_ascii_uppercase();
    if !upper.starts_with("* ") || !upper.contains(" FETCH ") || !upper.contains("MODSEQ") {
        return None;
    }
    let _mod_seq = number_after_atom::<u64>(line, "MODSEQ")?;
    number_after_atom(line, "UID")
}

/// Add the UIDs of a `VANISHED` response to `values`. Returns false if there
/// are too many of them.
fn collect_vanished_uids(line: &str, values: &mut BTreeSet<u32>) -> bool {
    let trimmed = line.trim();
    let upper = trimmed.to_ascii_uppercase();
    let Some(mut rest) = upper
        .starts_with("* VANISHED")
        .then(|| trimmed["* VANISHED".len()..].trim())
    else {
        return true;
    };
    if rest.to_ascii_uppercase().starts_with("(EARLIER)") {
        rest = rest["(EARLIER)".len()..].trim();
    }
    collect_uid_sequence_set(rest, values)
}

fn parse_highest_mod_seq(line: &str) -> Option<u64> {
    number_after_atom(line, "HIGHESTMODSEQ")
}

fn number_after_atom<T: std::str::FromStr>(line: &str, atom: &str) -> Option<T> {
    let tokens: Vec<&str> = line
        .split(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '(' | ')' | '[' | ']'))
        .filter(|token| !token.is_empty())
        .collect();
    tokens.windows(2).find_map(|pair| {
        pair[0]
            .eq_ignore_ascii_case(atom)
            .then(|| pair[1].parse::<T>().ok())
            .flatten()
    })
}

fn collect_uid_sequence_set(uid_set: &str, values: &mut BTreeSet<u32>) -> bool {
    for part in uid_set
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.contains('*'))
    {
        let (start, end) = part.split_once(':').unwrap_or((part, part));
        let (Ok(start), Ok(end)) = (start.parse::<u32>(), end.parse::<u32>()) else {
            continue;
        };
        for uid in start.min(end)..=start.max(end) {
            values.insert(uid);
            if values.len() > MAX_EXPANDED_UID_SET_VALUES {
                return false;
            }
        }
    }
    true
}

fn qresync_known_uid_set(known_uid_set: &str) -> String {
    let trimmed = known_uid_set.trim();
    if trimmed.contains('*') {
        String::new()
    } else {
        trimmed.to_string()
    }
}

pub(super) fn classify_qresync_fetch_uids(
    fetched_uids: &[u32],
    last_uid: Option<u32>,
) -> (Vec<u32>, Vec<u32>) {
    let Some(last_uid) = last_uid else {
        return (Vec::new(), fetched_uids.to_vec());
    };
    let (new, changed): (Vec<_>, Vec<_>) = fetched_uids
        .iter()
        .copied()
        .partition(|uid| *uid > last_uid);
    (new, changed)
}

fn union_sorted_u32(left: &[u32], right: &[u32]) -> Vec<u32> {
    let mut values = BTreeSet::new();
    values.extend(left.iter().copied());
    values.extend(right.iter().copied());
    values.into_iter().collect()
}

fn max_optional_u64(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn requires_uid_validity_resync(request: &SyncRequest, stats: &MailboxStats) -> bool {
    request.known_uid_validity.is_some()
        && stats.uid_validity.is_some()
        && request.known_uid_validity != stats.uid_validity
}

async fn sync_new_uids(
    selected: &mut SelectedSession,
    last_uid: Option<u32>,
) -> Result<Vec<u32>, MailJniError> {
    let Some(last_uid) = last_uid else {
        return Ok(Vec::new());
    };
    let Some(start) = last_uid.checked_add(1) else {
        return Ok(Vec::new());
    };
    let mut uids = selected
        .uid_search_raw(&format!("UID {start}:*"))
        .await
        .map_err(map_imap_error)?;
    // `n:*` always matches the last message, even if its UID is below n
    // (RFC 3501 §6.4.8).
    uids.retain(|uid| *uid > last_uid);
    Ok(uids)
}

async fn sync_changed_uids(
    selected: &mut SelectedSession,
    last_mod_seq: Option<u64>,
) -> Result<Vec<u32>, MailJniError> {
    let Some(last_mod_seq) = last_mod_seq else {
        return Ok(Vec::new());
    };
    if !selected.capabilities.condstore {
        return Err(MailJniError::UnsupportedAuth(
            "server does not advertise CONDSTORE".to_string(),
        ));
    }
    selected
        .uid_search_raw(&format!("MODSEQ {last_mod_seq}"))
        .await
        .map_err(map_imap_error)
}

async fn sync_vanished_uids(
    selected: &mut SelectedSession,
    known_uid_set: &str,
) -> Result<Vec<u32>, MailJniError> {
    if known_uid_set.is_empty() {
        return Ok(Vec::new());
    }
    let existing = selected
        .uid_search_raw(&format!("UID {known_uid_set}"))
        .await
        .map_err(map_imap_error)?;
    uid_set_difference(known_uid_set, &existing)
}

fn sync_result_from_stats(
    stats: MailboxStats,
    requires_full_resync: bool,
    new_uids: Vec<u32>,
    changed_uids: Vec<u32>,
    vanished_uids: Vec<u32>,
) -> SyncResult {
    SyncResult {
        mailbox: stats.mailbox,
        uid_validity: stats.uid_validity,
        uid_next: stats.uid_next,
        highest_mod_seq: stats.highest_mod_seq,
        requires_full_resync,
        new_uids,
        changed_uids,
        vanished_uids,
    }
}

async fn cache_mailbox_sync_state(session_id: i64, account_id: &str, sync: &SyncResult) {
    if !runtime_config()
        .lock()
        .await
        .effective_cache_fetched_messages()
    {
        return;
    }
    let state = LocalMailboxState {
        account_id: account_id.to_string(),
        mailbox: sync.mailbox.clone(),
        uid_validity: sync.uid_validity,
        uid_next: sync.uid_next,
        highest_mod_seq: sync.highest_mod_seq,
        known_uid_set: String::new(),
        updated_at_ms: 0,
    };
    if let Err(error) = save_local_mailbox_state(state).await {
        warn!(session_id, error = %error, "failed to cache mailbox sync state");
    }
}
