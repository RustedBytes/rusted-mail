//! Message summary, body, and attachment fetching.

use super::{
    AttachmentChunk, AttachmentChunkRequest, AttachmentData, BodyOptions,
    CryptoVerificationOptions, FetchQuery, FetchResult, MailJniError, MailSession, MessageBody,
    MessageSummary, RuntimeConfig, SummaryPreviewStrategy, apply_crypto_revocation_policy,
    attachment_chunk_from_raw, attachment_from_raw, attachment_source_message,
    body_from_raw_with_options, bootstrap_crypto_trust_candidates, cache_body, cache_summaries,
    debug, effective_crypto_verification_options, ensure_attachment_size, ensure_message_size,
    info, inspect_raw_message_crypto, map_imap_error, reconnect_locked, runtime_config,
    select_mailbox_locked, selected_mut, sender_policy_identities, should_retry_read_error,
    summary_from_fetch, validate_uid_set, warn, with_session,
};

pub async fn fetch_messages(
    session_id: i64,
    query_json: String,
) -> Result<Vec<MessageSummary>, MailJniError> {
    let query: FetchQuery = serde_json::from_str(&query_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_uid_set(&query.uid_set)?;
    let config = runtime_config().lock().await.clone();
    let (effective_limit, include_preview) = effective_fetch_query(&query, &config);
    debug!(
        session_id,
        mailbox = %query.mailbox,
        uid_set = %query.uid_set,
        limit = effective_limit,
        include_preview,
        "fetching message summaries"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let fetch_items = summary_fetch_items_with_config(include_preview, &config);
        let results = uid_fetch_with_retry_locked(
            session_id,
            &mut locked,
            &query.mailbox,
            true,
            &query.uid_set,
            &fetch_items,
        )
        .await?;
        let summaries = summaries_from_fetch_results(results, effective_limit);
        if config.effective_cache_fetched_messages() {
            cache_summaries(&locked.account.email, &query.mailbox, &summaries).await;
        }
        info!(
            session_id,
            mailbox = %query.mailbox,
            message_count = summaries.len(),
            "message summaries fetched"
        );
        Ok(summaries)
    })
    .await
}

fn effective_fetch_query(query: &FetchQuery, config: &RuntimeConfig) -> (usize, bool) {
    let limit = config
        .limits
        .max_fetch_limit
        .map_or(query.limit, |max| query.limit.min(max));
    let include_preview = config
        .fetch
        .include_preview_by_default
        .unwrap_or(query.include_preview);
    (limit, include_preview)
}

fn summaries_from_fetch_results(results: Vec<FetchResult>, limit: usize) -> Vec<MessageSummary> {
    results
        .into_iter()
        .rev()
        .take(limit)
        .map(|result| {
            summary_from_fetch(
                result.seq,
                result.uid,
                result.flags,
                result.internal_date,
                result.size,
                result.body.as_deref(),
            )
        })
        .collect()
}

#[cfg(test)]
#[must_use]
pub fn summary_fetch_items(include_preview: bool) -> String {
    summary_fetch_items_with_config(include_preview, &RuntimeConfig::default())
}

#[cfg(test)]
#[must_use]
pub fn summary_fetch_items_with_config_for_test(
    include_preview: bool,
    config: &RuntimeConfig,
) -> String {
    summary_fetch_items_with_config(include_preview, config)
}

fn summary_fetch_items_with_config(include_preview: bool, config: &RuntimeConfig) -> String {
    if !include_preview {
        return "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])".to_string();
    }

    match config
        .fetch
        .summary_preview_strategy
        .unwrap_or(SummaryPreviewStrategy::Bounded)
    {
        SummaryPreviewStrategy::FullBody => {
            "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])".to_string()
        }
        SummaryPreviewStrategy::HeaderOnly => {
            "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])".to_string()
        }
        SummaryPreviewStrategy::Bounded => format!(
            "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.{}>)",
            config.effective_summary_preview_bytes()
        ),
    }
}

fn parse_body_options(
    options_json: &str,
    config: &RuntimeConfig,
) -> Result<BodyOptions, MailJniError> {
    let json = if options_json.trim().is_empty() {
        "{}"
    } else {
        options_json
    };
    let mut options: BodyOptions =
        serde_json::from_str(json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if options_json.trim().is_empty() {
        if let Some(mailbox) = config.fetch.default_mailbox.as_deref() {
            options.mailbox = mailbox.to_string();
        }
        if let Some(mark_seen) = config.fetch.mark_seen_by_default {
            options.mark_seen = mark_seen;
        }
        if let Some(include_raw) = config.fetch.include_raw_by_default {
            options.include_raw = include_raw;
        }
    }
    Ok(options)
}

pub(super) fn body_fetch_items(mark_seen: bool) -> &'static str {
    if mark_seen {
        "(UID BODY[])"
    } else {
        "(UID BODY.PEEK[])"
    }
}

fn runtime_crypto_verification_options(
    config: &RuntimeConfig,
    requested: Option<&CryptoVerificationOptions>,
) -> Option<CryptoVerificationOptions> {
    let mut options = requested.cloned().unwrap_or(CryptoVerificationOptions {
        materials: Vec::new(),
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    });
    let defaults = &config.crypto_defaults;
    let mut changed = requested.is_some();
    if let Some(value) = defaults.require_signed {
        options.require_signed = value;
        changed = true;
    }
    if let Some(value) = defaults.require_valid_signature {
        options.require_valid_signature = value;
        changed = true;
    }
    if let Some(value) = defaults.require_trusted_signer {
        options.require_trusted_signer = value;
        changed = true;
    }
    changed.then_some(options)
}

async fn fetch_body_bytes_locked(
    session_id: i64,
    locked: &mut MailSession,
    uid: u32,
    mailbox: &str,
    mark_seen: bool,
) -> Result<Vec<u8>, MailJniError> {
    uid_fetch_with_retry_locked(
        session_id,
        locked,
        mailbox,
        false,
        &uid.to_string(),
        body_fetch_items(mark_seen),
    )
    .await?
    .into_iter()
    .find_map(|result| result.body)
    .ok_or(MailJniError::NotFound)
}

pub(super) async fn ensure_fetch_body_size_allowed_locked(
    session_id: i64,
    locked: &mut MailSession,
    uid: u32,
    mailbox: &str,
    config: &RuntimeConfig,
) -> Result<(), MailJniError> {
    if config.effective_max_message_bytes().is_none() {
        return Ok(());
    }

    let results = uid_fetch_with_retry_locked(
        session_id,
        locked,
        mailbox,
        true,
        &uid.to_string(),
        "(UID RFC822.SIZE)",
    )
    .await?;
    let Some(size) = results
        .into_iter()
        .find(|result| result.uid == Some(uid))
        .and_then(|result| result.size)
    else {
        return Ok(());
    };
    ensure_message_size(size as usize, config)
}

async fn uid_fetch_with_retry_locked(
    session_id: i64,
    locked: &mut MailSession,
    mailbox: &str,
    read_only: bool,
    uid_set: &str,
    items: &str,
) -> Result<Vec<FetchResult>, MailJniError> {
    let mut retried = false;
    loop {
        let result = uid_fetch_once_locked(locked, mailbox, read_only, uid_set, items).await;
        match result {
            Ok(results) => return Ok(results),
            Err(error) if !retried && should_retry_read_error(&error) => {
                retried = true;
                reconnect_locked(session_id, locked).await?;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn uid_fetch_once_locked(
    locked: &mut MailSession,
    mailbox: &str,
    read_only: bool,
    uid_set: &str,
    items: &str,
) -> Result<Vec<FetchResult>, MailJniError> {
    select_mailbox_locked(locked, mailbox, read_only).await?;
    selected_mut(locked)?
        .uid_fetch(uid_set, items)
        .await
        .map_err(map_imap_error)
}

pub async fn fetch_message_body(
    session_id: i64,
    uid: u32,
    options_json: String,
) -> Result<MessageBody, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let options = parse_body_options(&options_json, &config)?;
    debug!(
        session_id,
        uid,
        mark_seen = options.mark_seen,
        include_raw = options.include_raw,
        "fetching message body"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        ensure_fetch_body_size_allowed_locked(
            session_id,
            &mut locked,
            uid,
            &options.mailbox,
            &config,
        )
        .await?;
        let body = fetch_body_bytes_locked(
            session_id,
            &mut locked,
            uid,
            &options.mailbox,
            options.mark_seen,
        )
        .await?;
        let (parsed, contacts, domains) = parse_fetched_body_with_runtime_policy(
            uid,
            &locked.account.email,
            &body,
            &options,
            &config,
        )
        .await?;
        if let Err(error) = bootstrap_crypto_trust_candidates(
            &locked.account.email,
            &body,
            &contacts,
            &domains,
            &parsed.crypto,
        )
        .await
        {
            warn!(session_id, uid, error = %error, "crypto trust bootstrap failed");
        }
        if config.effective_cache_fetched_messages() {
            cache_body(&locked.account.email, &options.mailbox, &parsed).await;
        }
        info!(session_id, uid, "message body fetched");
        Ok(parsed)
    })
    .await
}

async fn parse_fetched_body_with_runtime_policy(
    uid: u32,
    account_email: &str,
    body: &[u8],
    options: &BodyOptions,
    config: &RuntimeConfig,
) -> Result<(MessageBody, Vec<String>, Vec<String>), MailJniError> {
    ensure_message_size(body.len(), config)?;
    let (contacts, domains) = sender_policy_identities(body);
    let protocol = inspect_raw_message_crypto(body, None).protocol;
    let requested_crypto_verification =
        runtime_crypto_verification_options(config, options.crypto_verification.as_ref());
    let effective_crypto_verification = effective_crypto_verification_options(
        account_email,
        protocol,
        &contacts,
        &domains,
        requested_crypto_verification.as_ref(),
    )
    .await?;
    let mut effective_options = options.clone();
    effective_options.crypto_verification = effective_crypto_verification;
    let mut parsed = body_from_raw_with_options(uid, body, &effective_options);
    apply_crypto_revocation_policy(account_email, &mut parsed.crypto).await?;
    Ok((parsed, contacts, domains))
}

pub async fn fetch_attachment(
    session_id: i64,
    uid: u32,
    index: usize,
    options_json: String,
) -> Result<AttachmentData, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let options = parse_body_options(&options_json, &config)?;
    debug!(
        session_id,
        uid,
        index,
        mailbox = %options.mailbox,
        mark_seen = options.mark_seen,
        "fetching attachment"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let body = fetch_body_bytes_locked(
            session_id,
            &mut locked,
            uid,
            &options.mailbox,
            options.mark_seen,
        )
        .await?;
        let message = attachment_source_message(&body, options.crypto_decryption.as_ref())?;
        let attachment = attachment_from_raw(uid, &message, index)?;
        ensure_attachment_size(attachment.size, config.effective_max_attachment_bytes())?;
        info!(
            session_id,
            uid,
            index,
            size = attachment.size,
            "attachment fetched"
        );
        Ok(attachment)
    })
    .await
}

pub async fn fetch_attachment_chunk(
    session_id: i64,
    uid: u32,
    index: usize,
    request_json: String,
) -> Result<AttachmentChunk, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let request = parse_attachment_chunk_request(&request_json, &config)?;
    debug!(
        session_id,
        uid,
        index,
        mailbox = %request.mailbox,
        offset = request.offset,
        length = request.length,
        mark_seen = request.mark_seen,
        "fetching attachment chunk"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let body = fetch_body_bytes_locked(
            session_id,
            &mut locked,
            uid,
            &request.mailbox,
            request.mark_seen,
        )
        .await?;
        let message = attachment_source_message(&body, request.crypto_decryption.as_ref())?;
        let chunk =
            attachment_chunk_from_raw(uid, &message, index, request.offset, request.length)?;
        info!(
            session_id,
            uid,
            index,
            offset = chunk.offset,
            length = chunk.length,
            size = chunk.size,
            eof = chunk.eof,
            "attachment chunk fetched"
        );
        Ok(chunk)
    })
    .await
}

fn parse_attachment_chunk_request(
    request_json: &str,
    config: &RuntimeConfig,
) -> Result<AttachmentChunkRequest, MailJniError> {
    let request_json_was_empty = request_json.trim().is_empty();
    let json = if request_json_was_empty {
        "{}"
    } else {
        request_json
    };
    let mut request: AttachmentChunkRequest =
        serde_json::from_str(json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if request_json_was_empty {
        apply_default_attachment_chunk_options(&mut request, config);
    }
    ensure_attachment_size(request.length, config.effective_attachment_chunk_bytes())?;
    ensure_attachment_size(request.length, config.effective_max_attachment_bytes())?;
    Ok(request)
}

fn apply_default_attachment_chunk_options(
    request: &mut AttachmentChunkRequest,
    config: &RuntimeConfig,
) {
    if let Some(mailbox) = config.fetch.default_mailbox.as_deref() {
        request.mailbox = mailbox.to_string();
    }
    if let Some(mark_seen) = config.fetch.mark_seen_by_default {
        request.mark_seen = mark_seen;
    }
    request.length = config.effective_attachment_chunk_bytes();
}
