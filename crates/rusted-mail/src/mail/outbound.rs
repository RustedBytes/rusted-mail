//! Outbound message composition and SMTP transport.

use super::{
    AccountConfig, AsyncSmtpConnection, ClientId, ComposedOutboundMessage, ContentType, Credential,
    Duration, ForwardRequest, HeaderEntry, HeaderName, HeaderValue, LettreAttachment,
    MailAttachment, MailJniError, Mailbox, Mechanism, Message, MessageBuilder, MessageCryptoStatus,
    MessagePriority, MultiPart, ReplyRequest, SendAndSaveComposition, SendRequest, ServerConfig,
    SinglePart, SmtpAuthMechanism, SmtpCertificate, SmtpCredentials, SmtpResponse, SmtpSendError,
    SocketAddr, TlsMode, TlsParameters, attachment_content_bytes, debug, protect_outbound, warn,
};

#[cfg(test)]
use super::{AsyncSmtpTransport, Tokio1Executor};

pub(crate) fn build_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<Message, MailJniError> {
    let SendRequest {
        from,
        to,
        cc,
        bcc,
        reply_to,
        subject,
        text,
        html,
        message_id,
        in_reply_to,
        references,
        priority,
        headers,
        attachments,
        crypto: _,
    } = request;
    let builder = outbound_message_builder(
        account,
        MessageHeaderRequest {
            from,
            to,
            cc,
            bcc,
            reply_to,
            subject,
            message_id,
            in_reply_to,
            references,
            priority,
            headers,
        },
    )?;
    let text = text.unwrap_or_default();
    if attachments.is_empty() {
        return build_simple_message(builder, text, html);
    }

    let parts = message_attachment_parts(attachments)?;
    let body = message_body_with_inline(text, html, parts.inline);
    build_attached_message(builder, body, parts.attachments)
}

pub(crate) fn compose_outbound_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<ComposedOutboundMessage, MailJniError> {
    let crypto = request.crypto.clone();
    let message = build_message(account, request)?;
    let envelope = message.envelope().clone();
    let raw = message.formatted();
    if let Some(crypto) = crypto {
        let protected = protect_outbound(raw, &crypto)?;
        return Ok(ComposedOutboundMessage {
            envelope,
            raw: protected.raw,
            crypto: protected.status,
        });
    }
    Ok(ComposedOutboundMessage {
        envelope,
        raw,
        crypto: MessageCryptoStatus::default(),
    })
}

pub(crate) fn compose_send_and_save_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<SendAndSaveComposition, MailJniError> {
    let composed = compose_outbound_message(account, request)?;
    let append_raw = composed.raw.clone();
    Ok(SendAndSaveComposition {
        composed,
        append_raw,
    })
}

struct MessageHeaderRequest {
    from: Option<String>,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
    subject: String,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Vec<String>,
    priority: Option<MessagePriority>,
    headers: Vec<HeaderEntry>,
}

struct MessageAttachmentParts {
    inline: Vec<SinglePart>,
    attachments: Vec<SinglePart>,
}

fn outbound_message_builder(
    account: &AccountConfig,
    request: MessageHeaderRequest,
) -> Result<MessageBuilder, MailJniError> {
    let mut builder = Message::builder()
        .from(parse_mailbox(
            request.from.as_deref().unwrap_or(&account.email),
        )?)
        .subject(request.subject);
    builder = apply_message_addresses(
        builder,
        request.to,
        request.cc,
        request.bcc,
        request.reply_to,
    )?;
    apply_message_headers(
        builder,
        request.message_id,
        request.in_reply_to,
        &request.references,
        request.priority,
        request.headers,
    )
}

fn apply_message_addresses(
    mut builder: MessageBuilder,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
) -> Result<MessageBuilder, MailJniError> {
    for addr in to {
        builder = builder.to(parse_mailbox(&addr)?);
    }
    for addr in cc {
        builder = builder.cc(parse_mailbox(&addr)?);
    }
    for addr in bcc {
        builder = builder.bcc(parse_mailbox(&addr)?);
    }
    for addr in reply_to {
        builder = builder.reply_to(parse_mailbox(&addr)?);
    }
    Ok(builder)
}

fn apply_message_headers(
    mut builder: MessageBuilder,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: &[String],
    priority: Option<MessagePriority>,
    headers: Vec<HeaderEntry>,
) -> Result<MessageBuilder, MailJniError> {
    if let Some(message_id) = message_id {
        builder = builder.message_id(Some(message_id));
    }
    if let Some(in_reply_to) = in_reply_to {
        builder = builder.in_reply_to(in_reply_to);
    }
    if !references.is_empty() {
        builder = builder.references(references.join(" "));
    }
    if let Some(priority) = priority {
        builder = apply_priority_headers(builder, priority);
    }
    for header in headers {
        builder = apply_custom_header(builder, header)?;
    }
    Ok(builder)
}

fn build_simple_message(
    builder: MessageBuilder,
    text: String,
    html: Option<String>,
) -> Result<Message, MailJniError> {
    match html {
        Some(html) => builder
            .multipart(MultiPart::alternative_plain_html(text, html))
            .map_err(|e| MailJniError::InvalidRequest(e.to_string())),
        None => builder
            .singlepart(SinglePart::plain(text))
            .map_err(|e| MailJniError::InvalidRequest(e.to_string())),
    }
}

fn message_attachment_parts(
    attachments: Vec<MailAttachment>,
) -> Result<MessageAttachmentParts, MailJniError> {
    let attachment_count = attachments.len();
    let mut inline = Vec::with_capacity(attachment_count);
    let mut regular = Vec::with_capacity(attachment_count);
    for attachment in attachments {
        let is_inline = attachment.inline;
        let part = message_attachment_part(attachment)?;
        if is_inline {
            inline.push(part);
        } else {
            regular.push(part);
        }
    }
    Ok(MessageAttachmentParts {
        inline,
        attachments: regular,
    })
}

fn message_attachment_part(attachment: MailAttachment) -> Result<SinglePart, MailJniError> {
    let bytes = attachment_content_bytes(&attachment)?;
    let content_type = attachment
        .content_type
        .parse::<ContentType>()
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if attachment.inline {
        let content_id = normalized_inline_content_id(attachment.content_id.as_deref())?;
        return Ok(
            LettreAttachment::new_inline_with_name(content_id, attachment.filename)
                .body(bytes, content_type),
        );
    }
    Ok(LettreAttachment::new(attachment.filename).body(bytes, content_type))
}

fn normalized_inline_content_id(content_id: Option<&str>) -> Result<String, MailJniError> {
    content_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            MailJniError::InvalidRequest("inline attachment requires contentId".to_string())
        })
        .map(|value| {
            value
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_string()
        })
}

fn message_body_with_inline(
    text: String,
    html: Option<String>,
    inline_parts: Vec<SinglePart>,
) -> MultiPart {
    match html {
        Some(html) if !inline_parts.is_empty() => {
            let mut related = MultiPart::related().singlepart(SinglePart::html(html));
            for part in inline_parts {
                related = related.singlepart(part);
            }
            MultiPart::alternative()
                .singlepart(SinglePart::plain(text))
                .multipart(related)
        }
        Some(html) => MultiPart::alternative_plain_html(text, html),
        None => {
            let mut mixed = MultiPart::mixed().singlepart(SinglePart::plain(text));
            for part in inline_parts {
                mixed = mixed.singlepart(part);
            }
            mixed
        }
    }
}

fn build_attached_message(
    builder: MessageBuilder,
    body: MultiPart,
    attachments: Vec<SinglePart>,
) -> Result<Message, MailJniError> {
    let mut mixed = MultiPart::mixed().multipart(body);
    for part in attachments {
        mixed = mixed.singlepart(part);
    }
    builder
        .multipart(mixed)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))
}

pub(crate) fn reply_to_send_request(request: ReplyRequest) -> Result<SendRequest, MailJniError> {
    let original_message_id = request.original_message_id.trim();
    if original_message_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "originalMessageId must not be empty".to_string(),
        ));
    }
    let mut references = request.original_references;
    if !references.iter().any(|value| value == original_message_id) {
        references.push(original_message_id.to_string());
    }
    Ok(SendRequest {
        from: request.from,
        to: request.to,
        cc: request.cc,
        bcc: request.bcc,
        reply_to: request.reply_to,
        subject: reply_subject(&request.subject),
        text: request.text,
        html: request.html,
        message_id: request.message_id,
        in_reply_to: Some(original_message_id.to_string()),
        references,
        priority: request.priority,
        headers: request.headers,
        attachments: request.attachments,
        crypto: request.crypto,
    })
}

pub(crate) fn forward_to_send_request(request: ForwardRequest) -> SendRequest {
    SendRequest {
        from: request.from,
        to: request.to,
        cc: request.cc,
        bcc: request.bcc,
        reply_to: request.reply_to,
        subject: forward_subject(&request.original_subject),
        text: request.text,
        html: request.html,
        message_id: request.message_id,
        in_reply_to: None,
        references: Vec::new(),
        priority: request.priority,
        headers: request.headers,
        attachments: request.attachments,
        crypto: request.crypto,
    }
}

fn reply_subject(subject: &str) -> String {
    if subject.trim_start().to_ascii_lowercase().starts_with("re:") {
        subject.to_string()
    } else {
        format!("Re: {subject}")
    }
}

fn forward_subject(subject: &str) -> String {
    let lower = subject.trim_start().to_ascii_lowercase();
    if lower.starts_with("fwd:") || lower.starts_with("fw:") {
        subject.to_string()
    } else {
        format!("Fwd: {subject}")
    }
}

fn apply_priority_headers(builder: MessageBuilder, priority: MessagePriority) -> MessageBuilder {
    match priority {
        MessagePriority::High => builder
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("X-Priority"),
                "1".to_string(),
            ))
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Importance"),
                "high".to_string(),
            )),
        MessagePriority::Normal => builder.raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str("Importance"),
            "normal".to_string(),
        )),
        MessagePriority::Low => builder
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("X-Priority"),
                "5".to_string(),
            ))
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Importance"),
                "low".to_string(),
            )),
    }
}

fn apply_custom_header(
    builder: MessageBuilder,
    header: HeaderEntry,
) -> Result<MessageBuilder, MailJniError> {
    let lower = header.name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "from"
            | "to"
            | "cc"
            | "bcc"
            | "reply-to"
            | "subject"
            | "content-type"
            | "content-transfer-encoding"
            | "mime-version"
    ) {
        return Err(MailJniError::InvalidRequest(format!(
            "custom header {} is managed by the message builder",
            header.name
        )));
    }
    let name = HeaderName::new_from_ascii(header.name)
        .map_err(|_| MailJniError::InvalidRequest("invalid custom header name".to_string()))?;
    if header.value.contains(['\r', '\n', '\0']) {
        return Err(MailJniError::InvalidRequest(
            "custom header value must not contain CR, LF, or NUL".to_string(),
        ));
    }
    Ok(builder.raw_header(HeaderValue::new(name, header.value)))
}

#[cfg(test)]
pub(crate) fn build_smtp_transport(
    account: &AccountConfig,
    smtp: &ServerConfig,
) -> Result<AsyncSmtpTransport<Tokio1Executor>, MailJniError> {
    build_smtp_transport_with_auth_mechanisms(account, smtp, &[])
}

#[cfg(test)]
pub(crate) fn build_smtp_transport_with_auth_mechanisms(
    account: &AccountConfig,
    smtp: &ServerConfig,
    allowed_mechanisms: &[SmtpAuthMechanism],
) -> Result<AsyncSmtpTransport<Tokio1Executor>, MailJniError> {
    let mut builder = match smtp.tls {
        TlsMode::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host),
        TlsMode::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host),
    }
    .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?
    .port(smtp.port)
    .timeout(Some(Duration::from_millis(smtp.timeout_ms)));

    let (credentials, mechanisms) = smtp_auth_for_account(account, allowed_mechanisms)?;
    builder = builder.credentials(credentials).authentication(mechanisms);
    Ok(builder.build())
}

pub(crate) async fn send_smtp_over_vetted_addrs(
    account: &AccountConfig,
    smtp: &ServerConfig,
    allowed_mechanisms: &[SmtpAuthMechanism],
    addrs: &[SocketAddr],
    composed: &ComposedOutboundMessage,
    timeout: Duration,
    trust_anchors: &[Vec<u8>],
) -> Result<SmtpResponse, SmtpSendError> {
    let (credentials, mechanisms) = smtp_auth_for_account(account, allowed_mechanisms)
        .map_err(SmtpSendError::InvalidRequest)?;
    let mut connection =
        connect_smtp_over_vetted_addrs(smtp, addrs, timeout, trust_anchors).await?;
    connection.auth(&mechanisms, &credentials).await?;
    match connection.send(&composed.envelope, &composed.raw).await {
        Ok(response) => {
            if let Err(error) = connection.quit().await {
                warn!(error = %error, "failed to close SMTP connection cleanly after send");
            }
            Ok(response)
        }
        Err(error) => {
            connection.abort().await;
            Err(SmtpSendError::Smtp(error))
        }
    }
}

pub(crate) async fn check_smtp_over_vetted_addrs(
    account: &AccountConfig,
    smtp: &ServerConfig,
    allowed_mechanisms: &[SmtpAuthMechanism],
    addrs: &[SocketAddr],
    timeout: Duration,
    trust_anchors: &[Vec<u8>],
) -> Result<(), SmtpSendError> {
    let (credentials, mechanisms) = smtp_auth_for_account(account, allowed_mechanisms)
        .map_err(SmtpSendError::InvalidRequest)?;
    let mut connection =
        connect_smtp_over_vetted_addrs(smtp, addrs, timeout, trust_anchors).await?;
    match connection.auth(&mechanisms, &credentials).await {
        Ok(_) => {
            if let Err(error) = connection.quit().await {
                warn!(error = %error, "failed to close SMTP connection cleanly after check");
            }
            Ok(())
        }
        Err(error) => {
            connection.abort().await;
            Err(SmtpSendError::Smtp(error))
        }
    }
}

async fn connect_smtp_over_vetted_addrs(
    smtp: &ServerConfig,
    addrs: &[SocketAddr],
    timeout: Duration,
    trust_anchors: &[Vec<u8>],
) -> Result<AsyncSmtpConnection, lettre::transport::smtp::Error> {
    let hello_name = ClientId::default();
    debug!(
        smtp_host = %smtp.host,
        smtp_port = smtp.port,
        resolved_addrs = addrs.len(),
        timeout_ms = timeout.as_millis(),
        "connecting SMTP"
    );
    let mut tls = TlsParameters::builder(smtp.host.clone());
    for certificate in trust_anchors {
        tls = tls.add_root_certificate(SmtpCertificate::from_der(certificate.clone())?);
    }
    let tls = tls.build()?;
    match smtp.tls {
        TlsMode::Tls => {
            AsyncSmtpConnection::connect_tokio1(addrs, Some(timeout), &hello_name, Some(tls), None)
                .await
        }
        TlsMode::StartTls => {
            let mut connection =
                AsyncSmtpConnection::connect_tokio1(addrs, Some(timeout), &hello_name, None, None)
                    .await?;
            connection.starttls(tls, &hello_name).await?;
            Ok(connection)
        }
    }
}

fn smtp_auth_for_account(
    account: &AccountConfig,
    allowed_mechanisms: &[SmtpAuthMechanism],
) -> Result<(SmtpCredentials, Vec<Mechanism>), MailJniError> {
    match &account.credential {
        Credential::Password { secret } => Ok((
            SmtpCredentials::new(account.username.clone(), secret.clone()),
            password_smtp_mechanisms(allowed_mechanisms)?,
        )),
        Credential::OAuth { access_token } => {
            if !allowed_mechanisms.is_empty()
                && !allowed_mechanisms.contains(&SmtpAuthMechanism::Xoauth2)
            {
                return Err(MailJniError::InvalidRequest(
                    "SMTP XOAUTH2 authentication is disabled by runtime config".to_string(),
                ));
            }
            Ok((
                SmtpCredentials::new(account.username.clone(), access_token.clone()),
                vec![Mechanism::Xoauth2],
            ))
        }
    }
}

fn password_smtp_mechanisms(
    allowed_mechanisms: &[SmtpAuthMechanism],
) -> Result<Vec<Mechanism>, MailJniError> {
    if allowed_mechanisms.is_empty() {
        return Ok(vec![Mechanism::Plain, Mechanism::Login]);
    }
    let mut mechanisms = Vec::new();
    if allowed_mechanisms.contains(&SmtpAuthMechanism::Plain) {
        mechanisms.push(Mechanism::Plain);
    }
    if allowed_mechanisms.contains(&SmtpAuthMechanism::Login) {
        mechanisms.push(Mechanism::Login);
    }
    if mechanisms.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "SMTP password authentication mechanisms are disabled by runtime config".to_string(),
        ));
    }
    Ok(mechanisms)
}

fn parse_mailbox(value: &str) -> Result<Mailbox, MailJniError> {
    value
        .parse()
        .map_err(|e| MailJniError::InvalidRequest(format!("invalid mailbox address: {e}")))
}
