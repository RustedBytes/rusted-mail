//! Outbound message composition and SMTP transport.

use base64::Engine as _;

use super::{
    AccountConfig, AsyncSmtpConnection, Body, ClientId, ComposedOutboundMessage,
    ContentTransferEncoding, ContentType, Credential, Data, Duration, Envelope, Extension,
    ForwardRequest, HeaderEntry, HeaderName, HeaderValue, LettreAttachment, Mail, MailAttachment,
    MailBodyParameter, MailJniError, MailParameter, Mailbox, Mechanism, Message, MessageBuilder,
    MessageCryptoStatus, MessagePriority, MultiPart, Rcpt, ReplyRequest, SendAndSaveComposition,
    SendRequest, ServerConfig, SinglePart, SmtpAuthMechanism, SmtpCertificate, SmtpCredentials,
    SmtpResponse, SmtpSendError, SocketAddr, TlsMode, TlsParameters, attachment_content_bytes,
    debug, protect_outbound, smtp_starttls, warn,
};

#[cfg(test)]
use super::{AsyncSmtpTransport, Tokio1Executor};

/// How a composed message will be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeMode {
    /// Transmitted over SMTP: `Bcc` is stripped and a recipient is required.
    Send,
    /// Stored for later editing: `Bcc` is kept and recipients are optional.
    Draft,
}

#[cfg(test)]
pub(crate) fn build_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<Message, MailJniError> {
    build_message_for(account, request, ComposeMode::Send)
}

fn build_message_for(
    account: &AccountConfig,
    request: SendRequest,
    mode: ComposeMode,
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
        crypto,
    } = request;
    let has_recipients = !(to.is_empty() && cc.is_empty() && bcc.is_empty());
    let sender = parse_mailbox(from.as_deref().unwrap_or(&account.email))?;
    let mut builder = outbound_message_builder(MessageHeaderRequest {
        from: sender.clone(),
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
    })?;
    if mode == ComposeMode::Draft {
        builder = builder.keep_bcc();
        if !has_recipients {
            // The envelope is never used for a stored draft, but lettre
            // refuses to build a message without one.
            let envelope = Envelope::new(Some(sender.email.clone()), vec![sender.email])
                .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
            builder = builder.envelope(envelope);
        }
    }
    let text = normalize_text_line_endings(text.unwrap_or_default());
    let html = html.map(normalize_text_line_endings);
    if attachments.is_empty() {
        return build_simple_message(builder, text, html);
    }

    let parts = message_attachment_parts(attachments, crypto.is_none())?;
    let body = message_body_with_inline(text, html, parts.inline);
    build_attached_message(builder, body, parts.attachments)
}

pub(crate) fn compose_outbound_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<ComposedOutboundMessage, MailJniError> {
    compose_message(account, request, ComposeMode::Send)
}

pub(crate) fn compose_draft_message(
    account: &AccountConfig,
    request: SendRequest,
) -> Result<ComposedOutboundMessage, MailJniError> {
    compose_message(account, request, ComposeMode::Draft)
}

fn compose_message(
    account: &AccountConfig,
    request: SendRequest,
    mode: ComposeMode,
) -> Result<ComposedOutboundMessage, MailJniError> {
    let crypto = request.crypto.clone();
    let message = build_message_for(account, request, mode)?;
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
    from: Mailbox,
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

fn outbound_message_builder(request: MessageHeaderRequest) -> Result<MessageBuilder, MailJniError> {
    let message_id = match request.message_id {
        Some(value) => Some(normalize_message_id(&value)?),
        None if has_custom_message_id(&request.headers) => None,
        None => Some(generate_message_id(request.from.email.domain())?),
    };
    let mut builder = Message::builder()
        .from(request.from)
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
        message_id,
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
        let ids = message_id_list(&in_reply_to)?;
        if !ids.is_empty() {
            builder = builder.in_reply_to(ids.join(" "));
        }
    }
    let mut ids = Vec::with_capacity(references.len());
    for reference in references {
        ids.extend(message_id_list(reference)?);
    }
    if !ids.is_empty() {
        builder = builder.references(ids.join(" "));
    }
    if let Some(priority) = priority {
        builder = apply_priority_headers(builder, priority);
    }
    for header in headers {
        builder = apply_custom_header(builder, header)?;
    }
    Ok(builder)
}

fn has_custom_message_id(headers: &[HeaderEntry]) -> bool {
    headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("message-id"))
}

/// Generates an RFC 5322 section 3.6.4 `msg-id` in the sender's domain, so the
/// device host name is not disclosed.
fn generate_message_id(domain: &str) -> Result<String, MailJniError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random)
        .map_err(|e| MailJniError::Internal(format!("could not generate a Message-ID: {e}")))?;
    let domain = url::Host::parse(domain)
        .map_or_else(|_| "localhost.invalid".to_string(), |host| host.to_string());
    Ok(format!("<{:032x}@{domain}>", u128::from_be_bytes(random)))
}

/// Splits a header value into bracketed RFC 5322 `msg-id`s. Parsed messages
/// expose identifiers without angle brackets, so both forms are accepted.
fn message_id_list(value: &str) -> Result<Vec<String>, MailJniError> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(MailJniError::InvalidRequest(
            "message identifiers must not contain CR, LF, or NUL".to_string(),
        ));
    }
    Ok(value
        .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>'))
        .filter(|id| !id.is_empty())
        .map(|id| format!("<{id}>"))
        .collect())
}

fn normalize_message_id(value: &str) -> Result<String, MailJniError> {
    let mut ids = message_id_list(value)?;
    match (ids.pop(), ids.is_empty()) {
        (Some(id), true) => Ok(id),
        _ => Err(MailJniError::InvalidRequest(
            "messageId must contain exactly one identifier".to_string(),
        )),
    }
}

/// RFC 5321 section 2.3.8 forbids bare CR and LF. lettre repairs LF in text
/// bodies but passes a lone CR through.
fn normalize_text_line_endings(value: String) -> String {
    if value.contains('\r') {
        value.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        value
    }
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
    allow_eight_bit: bool,
) -> Result<MessageAttachmentParts, MailJniError> {
    let attachment_count = attachments.len();
    let mut inline = Vec::with_capacity(attachment_count);
    let mut regular = Vec::with_capacity(attachment_count);
    for attachment in attachments {
        let is_inline = attachment.inline;
        let part = message_attachment_part(attachment, allow_eight_bit)?;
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

fn message_attachment_part(
    attachment: MailAttachment,
    allow_eight_bit: bool,
) -> Result<SinglePart, MailJniError> {
    let bytes = attachment_content_bytes(&attachment)?;
    let content_type = attachment
        .content_type
        .parse::<ContentType>()
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let (body, content_type) = encode_attachment(
        bytes,
        &attachment.content_type,
        content_type,
        allow_eight_bit,
    );
    if attachment.inline {
        let content_id = normalized_inline_content_id(attachment.content_id.as_deref())?;
        return Ok(
            LettreAttachment::new_inline_with_name(content_id, attachment.filename)
                .body(body, content_type),
        );
    }
    Ok(LettreAttachment::new(attachment.filename).body(body, content_type))
}

/// Selects a transfer encoding that never leaves bare CR or LF on the wire.
///
/// Attachments use base64 so their bytes survive unchanged. RFC 2046 section
/// 5.2.1 forbids that for `message/rfc822`, which is sent verbatim when its
/// lines fit; composite types that cannot be are sent as opaque data.
fn encode_attachment(
    bytes: Vec<u8>,
    declared_type: &str,
    content_type: ContentType,
    allow_eight_bit: bool,
) -> (Body, ContentType) {
    let essence = declared_type.trim().to_ascii_lowercase();
    let is_message = essence.starts_with("message/");
    if is_message && let Some(body) = identity_encoded_message(&bytes, allow_eight_bit) {
        return (body, content_type);
    }
    let content_type = if is_message || essence.starts_with("multipart/") {
        ContentType::parse("application/octet-stream").unwrap_or(content_type)
    } else {
        content_type
    };
    let encoded = base64::prelude::BASE64_STANDARD.encode(&bytes);
    let mut wrapped = Vec::with_capacity(encoded.len() + encoded.len() / 38);
    for (index, line) in encoded.as_bytes().chunks(76).enumerate() {
        if index > 0 {
            wrapped.extend_from_slice(b"\r\n");
        }
        wrapped.extend_from_slice(line);
    }
    (
        Body::dangerous_pre_encoded(wrapped, ContentTransferEncoding::Base64),
        content_type,
    )
}

fn identity_encoded_message(bytes: &[u8], allow_eight_bit: bool) -> Option<Body> {
    const MAX_LINE_OCTETS: usize = 998;

    let ascii = bytes.is_ascii();
    if bytes.contains(&0) || !(ascii || allow_eight_bit) {
        return None;
    }
    let mut canonical = Vec::with_capacity(bytes.len() + bytes.len() / 32);
    let mut line_start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            byte @ (b'\r' | b'\n') => {
                canonical.extend_from_slice(b"\r\n");
                line_start = canonical.len();
                if byte == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
                    index += 1;
                }
            }
            byte => {
                canonical.push(byte);
                if canonical.len() - line_start > MAX_LINE_OCTETS {
                    return None;
                }
            }
        }
        index += 1;
    }
    let encoding = if ascii {
        ContentTransferEncoding::SevenBit
    } else {
        ContentTransferEncoding::EightBit
    };
    Some(Body::dangerous_pre_encoded(canonical, encoding))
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
    let Some(original_message_id) = message_id_list(&request.original_message_id)?.pop() else {
        return Err(MailJniError::InvalidRequest(
            "originalMessageId must not be empty".to_string(),
        ));
    };
    let mut references = Vec::with_capacity(request.original_references.len() + 1);
    for reference in &request.original_references {
        references.extend(message_id_list(reference)?);
    }
    if !references.contains(&original_message_id) {
        references.push(original_message_id.clone());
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
        in_reply_to: Some(original_message_id),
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
    // RFC 5322 section 3.6.8: ftext is printable US-ASCII except ':'.
    if header.name.is_empty()
        || !header
            .name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
    {
        return Err(MailJniError::InvalidRequest(
            "invalid custom header name".to_string(),
        ));
    }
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
    let (credentials, mechanisms) =
        smtp_auth_for_account(account, allowed_mechanisms).map_err(SmtpSendError::Other)?;
    let mut connection =
        connect_smtp_over_vetted_addrs(smtp, addrs, timeout, trust_anchors).await?;
    smtp_step(timeout, connection.auth(&mechanisms, &credentials))
        .await?
        .map_err(SmtpSendError::Auth)?;
    let result = submit_message(&mut connection, composed, timeout).await;
    // The outcome is already decided, so a slow QUIT must not change it.
    let close = async {
        match &result {
            Ok(_) => {
                if let Err(error) = connection.quit().await {
                    warn!(error = %error, "failed to close SMTP connection cleanly after send");
                }
            }
            Err(_) => connection.abort().await,
        }
    };
    if tokio::time::timeout(SMTP_CLOSE_TIMEOUT, close)
        .await
        .is_err()
    {
        warn!("timed out closing SMTP connection");
    }
    result
}

const SMTP_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// RFC 5321 section 4.5.3.2.6 asks for 10 minutes after the final dot: giving
/// up earlier typically causes duplicate deliveries.
const SMTP_DATA_TERMINATION_TIMEOUT: Duration = Duration::from_mins(10);
/// Slowest upload rate that is still considered progress.
const SMTP_MIN_UPLOAD_BYTES_PER_SECOND: u64 = 4 * 1024;

fn message_transfer_timeout(size: usize, command_timeout: Duration) -> Duration {
    let size = u64::try_from(size).unwrap_or(u64::MAX);
    let upload = Duration::from_secs(size / SMTP_MIN_UPLOAD_BYTES_PER_SECOND);
    SMTP_DATA_TERMINATION_TIMEOUT
        .saturating_add(upload)
        .max(command_timeout)
}

/// Applies one per-command deadline, as RFC 5321 section 4.5.3.2 requires
/// instead of timing the whole transaction.
async fn smtp_step<T>(
    timeout: Duration,
    step: impl Future<Output = T>,
) -> Result<T, SmtpSendError> {
    tokio::time::timeout(timeout, step)
        .await
        .map_err(|_| SmtpSendError::Other(MailJniError::Network("SMTP send timed out".to_string())))
}

async fn submit_message(
    connection: &mut AsyncSmtpConnection,
    composed: &ComposedOutboundMessage,
    timeout: Duration,
) -> Result<SmtpResponse, SmtpSendError> {
    let parameters = mail_parameters(connection, composed)?;
    let sender = composed.envelope.from().cloned();
    smtp_step(timeout, connection.command(Mail::new(sender, parameters))).await??;
    for recipient in composed.envelope.to() {
        smtp_step(
            timeout,
            connection.command(Rcpt::new(recipient.clone(), Vec::new())),
        )
        .await??;
    }
    smtp_step(timeout, connection.command(Data)).await??;
    let transfer_timeout = message_transfer_timeout(composed.raw.len(), timeout);
    tokio::time::timeout(transfer_timeout, connection.message(&composed.raw))
        .await
        .map_err(|_| {
            SmtpSendError::Other(MailJniError::Network(
                "SMTP server did not confirm the message; it may have been delivered".to_string(),
            ))
        })?
        .map_err(SmtpSendError::Smtp)
}

fn mail_parameters(
    connection: &AsyncSmtpConnection,
    composed: &ComposedOutboundMessage,
) -> Result<Vec<MailParameter>, SmtpSendError> {
    let unsupported =
        |message: &str| SmtpSendError::Other(MailJniError::Server(message.to_string()));
    let server = connection.server_info();
    let mut parameters = Vec::new();
    // RFC 6531 section 3.4 covers header fields as well as the envelope.
    if has_non_ascii_address(&composed.envelope) || has_non_ascii_header(&composed.raw) {
        if !server.supports_feature(Extension::SmtpUtfEight) {
            return Err(unsupported(
                "message needs non-ASCII addresses but the server does not support SMTPUTF8",
            ));
        }
        parameters.push(MailParameter::SmtpUtfEight);
    }
    if !composed.raw.is_ascii() {
        if !server.supports_feature(Extension::EightBitMime) {
            return Err(unsupported(
                "message contains 8-bit data but the server does not support 8BITMIME",
            ));
        }
        parameters.push(MailParameter::Body(MailBodyParameter::EightBitMime));
    }
    Ok(parameters)
}

fn has_non_ascii_address(envelope: &Envelope) -> bool {
    envelope
        .from()
        .into_iter()
        .chain(envelope.to())
        .any(|address| !AsRef::<str>::as_ref(address).is_ascii())
}

fn has_non_ascii_header(raw: &[u8]) -> bool {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(raw.len());
    !raw[..end].is_ascii()
}

pub(crate) async fn check_smtp_over_vetted_addrs(
    account: &AccountConfig,
    smtp: &ServerConfig,
    allowed_mechanisms: &[SmtpAuthMechanism],
    addrs: &[SocketAddr],
    timeout: Duration,
    trust_anchors: &[Vec<u8>],
) -> Result<(), SmtpSendError> {
    let (credentials, mechanisms) =
        smtp_auth_for_account(account, allowed_mechanisms).map_err(SmtpSendError::Other)?;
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
            Err(SmtpSendError::Auth(error))
        }
    }
}

async fn connect_smtp_over_vetted_addrs(
    smtp: &ServerConfig,
    addrs: &[SocketAddr],
    timeout: Duration,
    trust_anchors: &[Vec<u8>],
) -> Result<AsyncSmtpConnection, SmtpSendError> {
    let hello_name = ClientId::default();
    debug!(
        smtp_host = %smtp.host,
        smtp_port = smtp.port,
        resolved_addrs = addrs.len(),
        timeout_ms = timeout.as_millis(),
        "connecting SMTP"
    );
    let connect = async {
        match smtp.tls {
            TlsMode::Tls => {
                let mut tls = TlsParameters::builder(smtp.host.clone());
                for certificate in trust_anchors {
                    tls = tls.add_root_certificate(SmtpCertificate::from_der(certificate.clone())?);
                }
                Ok(AsyncSmtpConnection::connect_tokio1(
                    addrs,
                    Some(timeout),
                    &hello_name,
                    Some(tls.build()?),
                    None,
                )
                .await?)
            }
            TlsMode::StartTls => {
                let tcp = tokio::net::TcpStream::connect(addrs)
                    .await
                    .map_err(|e| SmtpSendError::Other(MailJniError::Network(e.to_string())))?;
                let stream = smtp_starttls::upgrade_to_tls(
                    tcp,
                    &smtp.host,
                    &hello_name.to_string(),
                    trust_anchors,
                )
                .await
                .map_err(SmtpSendError::Other)?;
                Ok(
                    AsyncSmtpConnection::connect_with_transport(Box::new(stream), &hello_name)
                        .await?,
                )
            }
        }
    };
    smtp_step(timeout, connect).await?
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
