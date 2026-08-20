//! SMTP sending, draft composition, and sent-folder persistence.

use super::{
    ComposedOutboundMessage, Credential, Duration, ForwardRequest, ImapState, MailJniError,
    MailSession, ReplyRequest, RuntimeConfig, SaveDraftResult, SendAndSaveResult, SendRequest,
    SendResult, ServerConfig, SmtpSendError, SocketAddr, SpecialFolderAction,
    compose_outbound_message, compose_send_and_save_message, debug, decode_custom_trust_anchors,
    ensure_authenticated, ensure_message_size, forward_to_send_request, info, map_imap_error,
    prepare_send_request_runtime_policy, refresh_oauth_access_token, reply_to_send_request,
    resolve_runtime_host_socket_addrs, resolve_special_folder, runtime_config,
    send_smtp_over_vetted_addrs, validate_account_runtime_policy, warn, with_session,
};

pub async fn send_mail(session_id: i64, send_json: String) -> Result<SendResult, MailJniError> {
    let request: SendRequest = serde_json::from_str(&send_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_request_mail(session_id, request).await
}

pub async fn send_reply(session_id: i64, reply_json: String) -> Result<SendResult, MailJniError> {
    let request: ReplyRequest = serde_json::from_str(&reply_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_request_mail(session_id, reply_to_send_request(request)?).await
}

pub async fn send_forward(
    session_id: i64,
    forward_json: String,
) -> Result<SendResult, MailJniError> {
    let request: ForwardRequest = serde_json::from_str(&forward_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_request_mail(session_id, forward_to_send_request(request)).await
}

pub async fn send_and_save(
    session_id: i64,
    send_json: String,
) -> Result<SendAndSaveResult, MailJniError> {
    let request: SendRequest = serde_json::from_str(&send_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_and_save_request(session_id, request).await
}

pub async fn send_reply_and_save(
    session_id: i64,
    reply_json: String,
) -> Result<SendAndSaveResult, MailJniError> {
    let request: ReplyRequest = serde_json::from_str(&reply_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_and_save_request(session_id, reply_to_send_request(request)?).await
}

pub async fn send_forward_and_save(
    session_id: i64,
    forward_json: String,
) -> Result<SendAndSaveResult, MailJniError> {
    let request: ForwardRequest = serde_json::from_str(&forward_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    send_and_save_request(session_id, forward_to_send_request(request)).await
}

async fn send_and_save_request(
    session_id: i64,
    request: SendRequest,
) -> Result<SendAndSaveResult, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let request = prepare_send_request_runtime_policy(request, &config)?;
    let (send_result, raw) = with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        send_and_save_locked(session_id, &mut locked, request, &config).await
    })
    .await?;
    let sent_copy =
        append_raw_to_special_folder(session_id, raw, SpecialFolderAction::Sent, "sent copy")
            .await?;
    Ok(SendAndSaveResult {
        accepted: send_result.accepted,
        smtp_response: send_result.response,
        sent_mailbox: sent_copy.mailbox,
        appended: sent_copy.appended,
        append_response: sent_copy.response,
    })
}

async fn send_and_save_locked(
    session_id: i64,
    locked: &mut MailSession,
    request: SendRequest,
    config: &RuntimeConfig,
) -> Result<(SendResult, Vec<u8>), MailJniError> {
    validate_account_runtime_policy(&locked.account, config)?;
    let smtp = locked.account.smtp.clone().ok_or_else(|| {
        MailJniError::InvalidRequest("account has no SMTP server config".to_string())
    })?;
    log_send_request(session_id, &smtp, &request);
    let timeout = Duration::from_millis(smtp.timeout_ms);
    let prepared = compose_send_and_save_message(&locked.account, request)?;
    ensure_message_size(prepared.composed.raw.len(), config)?;
    log_composed_message(session_id, &prepared.composed);
    let response = send_smtp_with_refresh(locked, &smtp, prepared.composed, timeout).await?;
    info!(session_id, "message sent");
    Ok((
        SendResult {
            accepted: true,
            response,
        },
        prepared.append_raw,
    ))
}

fn log_send_request(session_id: i64, smtp: &ServerConfig, request: &SendRequest) {
    info!(
        session_id,
        smtp_host = %smtp.host,
        smtp_port = smtp.port,
        smtp_tls = ?smtp.tls,
        to_count = request.to.len(),
        cc_count = request.cc.len(),
        bcc_count = request.bcc.len(),
        attachment_count = request.attachments.len(),
        "sending message"
    );
}

fn log_composed_message(session_id: i64, composed: &ComposedOutboundMessage) {
    debug!(
        session_id,
        crypto_signed = composed.crypto.signed,
        crypto_encrypted = composed.crypto.encrypted,
        crypto_protocol = ?composed.crypto.protocol,
        "message composed"
    );
}

async fn send_request_mail(
    session_id: i64,
    request: SendRequest,
) -> Result<SendResult, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let request = prepare_send_request_runtime_policy(request, &config)?;
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        validate_account_runtime_policy(&locked.account, &config)?;
        let smtp = locked.account.smtp.clone().ok_or_else(|| {
            MailJniError::InvalidRequest("account has no SMTP server config".to_string())
        })?;
        info!(
            session_id,
            smtp_host = %smtp.host,
            smtp_port = smtp.port,
            smtp_tls = ?smtp.tls,
            to_count = request.to.len(),
            cc_count = request.cc.len(),
            bcc_count = request.bcc.len(),
            attachment_count = request.attachments.len(),
            "sending message"
        );
        let timeout = Duration::from_millis(smtp.timeout_ms);
        let composed = compose_outbound_message(&locked.account, request)?;
        ensure_message_size(composed.raw.len(), &config)?;
        debug!(
            session_id,
            crypto_signed = composed.crypto.signed,
            crypto_encrypted = composed.crypto.encrypted,
            crypto_protocol = ?composed.crypto.protocol,
            "message composed"
        );
        let response = send_smtp_with_refresh(&mut locked, &smtp, composed, timeout).await?;
        info!(session_id, "message sent");
        Ok(SendResult {
            accepted: true,
            response,
        })
    })
    .await
}

async fn send_smtp_with_refresh(
    locked: &mut MailSession,
    smtp: &ServerConfig,
    composed: ComposedOutboundMessage,
    timeout: Duration,
) -> Result<String, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let addrs =
        resolve_runtime_host_socket_addrs(&smtp.host, "smtp.host", smtp.port, &config).await?;
    let trust_anchors = decode_custom_trust_anchors(&config)?;
    match tokio::time::timeout(
        timeout,
        send_smtp_over_vetted_addrs(
            &locked.account,
            smtp,
            &config.sending.allowed_smtp_auth_mechanisms,
            &addrs,
            &composed,
            timeout,
            &trust_anchors,
        ),
    )
    .await
    {
        Err(_) => Err(MailJniError::Network("SMTP send timed out".to_string())),
        Ok(Ok(response)) => Ok(smtp_response_text(&response)),
        Ok(Err(SmtpSendError::InvalidRequest(error))) => Err(error),
        Ok(Err(SmtpSendError::Smtp(error))) => {
            retry_oauth_smtp_send(locked, smtp, addrs, composed, timeout, error).await
        }
    }
}

async fn retry_oauth_smtp_send(
    locked: &mut MailSession,
    smtp: &ServerConfig,
    addrs: Vec<SocketAddr>,
    composed: ComposedOutboundMessage,
    timeout: Duration,
    error: lettre::transport::smtp::Error,
) -> Result<String, MailJniError> {
    if !matches!(locked.account.credential, Credential::OAuth { .. }) {
        return Err(MailJniError::Server(error.to_string()));
    }
    warn!(error = %error, "SMTP send failed with OAuth credential; requesting refreshed token");
    let Some(new_token) =
        refresh_oauth_access_token(&locked.account.email, &locked.account.username)
    else {
        return Err(MailJniError::Server(error.to_string()));
    };
    locked.account.credential = Credential::OAuth {
        access_token: new_token,
    };
    let config = runtime_config().lock().await.clone();
    let trust_anchors = decode_custom_trust_anchors(&config)?;
    let response = tokio::time::timeout(
        timeout,
        send_smtp_over_vetted_addrs(
            &locked.account,
            smtp,
            &config.sending.allowed_smtp_auth_mechanisms,
            &addrs,
            &composed,
            timeout,
            &trust_anchors,
        ),
    )
    .await
    .map_err(|_| MailJniError::Network("SMTP send timed out".to_string()))?
    .map_err(|error| match error {
        SmtpSendError::InvalidRequest(error) => error,
        SmtpSendError::Smtp(error) => MailJniError::Server(error.to_string()),
    })?;
    Ok(smtp_response_text(&response))
}

fn smtp_response_text(response: &lettre::transport::smtp::response::Response) -> String {
    response.message().collect::<Vec<_>>().join(" ")
}

pub async fn save_draft(
    session_id: i64,
    send_json: String,
) -> Result<SaveDraftResult, MailJniError> {
    let request: SendRequest = serde_json::from_str(&send_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    save_draft_request(session_id, request).await
}

pub async fn save_reply_draft(
    session_id: i64,
    reply_json: String,
) -> Result<SaveDraftResult, MailJniError> {
    let request: ReplyRequest = serde_json::from_str(&reply_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    save_draft_request(session_id, reply_to_send_request(request)?).await
}

pub async fn save_forward_draft(
    session_id: i64,
    forward_json: String,
) -> Result<SaveDraftResult, MailJniError> {
    let request: ForwardRequest = serde_json::from_str(&forward_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    save_draft_request(session_id, forward_to_send_request(request)).await
}

async fn save_draft_request(
    session_id: i64,
    request: SendRequest,
) -> Result<SaveDraftResult, MailJniError> {
    append_request_to_special_folder(session_id, request, SpecialFolderAction::Drafts, "draft")
        .await
}

async fn append_request_to_special_folder(
    session_id: i64,
    request: SendRequest,
    action: SpecialFolderAction,
    operation_name: &'static str,
) -> Result<SaveDraftResult, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let request = prepare_send_request_runtime_policy(request, &config)?;
    let target = resolve_special_folder(session_id, action).await?;
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        validate_account_runtime_policy(&locked.account, &config)?;
        info!(
            session_id,
            mailbox = %target,
            to_count = request.to.len(),
            cc_count = request.cc.len(),
            bcc_count = request.bcc.len(),
            attachment_count = request.attachments.len(),
            operation = operation_name,
            "appending composed message"
        );
        let bytes = compose_outbound_message(&locked.account, request)?.raw;
        ensure_message_size(bytes.len(), &config)?;
        append_raw_to_mailbox_locked(session_id, &mut locked, target, operation_name, bytes).await
    })
    .await
}

async fn append_raw_to_special_folder(
    session_id: i64,
    raw: Vec<u8>,
    action: SpecialFolderAction,
    operation_name: &'static str,
) -> Result<SaveDraftResult, MailJniError> {
    let target = resolve_special_folder(session_id, action).await?;
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        append_raw_to_mailbox_locked(session_id, &mut locked, target, operation_name, raw).await
    })
    .await
}

async fn append_raw_to_mailbox_locked(
    session_id: i64,
    locked: &mut MailSession,
    target: String,
    operation_name: &'static str,
    bytes: Vec<u8>,
) -> Result<SaveDraftResult, MailJniError> {
    ensure_authenticated(locked).await?;
    let response = match &mut locked.imap {
        ImapState::Authenticated(session) => session
            .append_message(&target, &bytes)
            .await
            .map_err(map_imap_error)?,
        _ => unreachable!(),
    };
    info!(
        session_id,
        mailbox = %target,
        operation = operation_name,
        "composed message appended"
    );
    Ok(SaveDraftResult {
        mailbox: target,
        appended: true,
        response: String::from_utf8_lossy(&response).trim().to_string(),
    })
}
