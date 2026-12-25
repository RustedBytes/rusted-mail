//! MIME message summaries, bodies, attachments, and sender identities.

use std::borrow::Cow;

use super::*;

fn message_headers(message: &ParsedMessage<'_>, _raw: &[u8]) -> Vec<MessageHeader> {
    message
        .headers_raw()
        .map(|(name, value)| MessageHeader {
            name: name.to_string(),
            value: normalize_header_value(value),
        })
        .collect()
}

fn normalize_header_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn header_value(headers: &[MessageHeader], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.clone())
        .filter(|value| !value.trim().is_empty())
}

fn list_unsubscribe_targets(headers: &[MessageHeader]) -> Vec<String> {
    let Some(value) = header_value(headers, "List-Unsubscribe") else {
        return Vec::new();
    };
    let bracketed = angle_bracket_values(&value);
    if !bracketed.is_empty() {
        return bracketed;
    }
    value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn angle_bracket_values(value: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        let after_start = &rest[start + 1..];
        let Some(end) = after_start.find('>') else {
            break;
        };
        let target = after_start[..end].trim();
        if !target.is_empty() {
            values.push(target.to_string());
        }
        rest = &after_start[end + 1..];
    }
    values
}

pub(crate) fn summary_from_fetch(
    seq: u32,
    uid: Option<u32>,
    flags: Vec<String>,
    internal_date: Option<String>,
    size: Option<u32>,
    raw: Option<&[u8]>,
) -> MessageSummary {
    let parsed = raw.and_then(|bytes| MessageParser::default().parse(bytes));
    let mut crypto = inspect_raw_message_crypto(raw.unwrap_or(&[]), None);
    let parsed_crypto = parsed
        .as_ref()
        .map(|message| inspect_message_crypto(message, None))
        .unwrap_or_default();
    if parsed_crypto.protocol.is_some() || parsed_crypto.signed || parsed_crypto.encrypted {
        crypto = parsed_crypto;
    }
    let headers = summary_headers(parsed.as_ref(), raw);
    let list_unsubscribe = list_unsubscribe_targets(&headers);
    let list_unsubscribe_post = header_value(&headers, "List-Unsubscribe-Post");
    let fields = summary_fields(parsed.as_ref());
    let flag_state = summary_flag_state(&flags);
    MessageSummary {
        seq,
        uid,
        flags,
        seen: flag_state.seen,
        answered: flag_state.answered,
        flagged: flag_state.flagged,
        deleted: flag_state.deleted,
        draft: flag_state.draft,
        size,
        internal_date,
        subject: fields.subject,
        from: fields.from,
        to: fields.to,
        cc: fields.cc,
        reply_to: fields.reply_to,
        message_id: fields.message_id,
        headers,
        list_unsubscribe,
        list_unsubscribe_post,
        date: fields.date,
        preview: fields.preview,
        attachment_count: fields.attachment_count,
        crypto,
    }
}

#[derive(Default)]
struct SummaryFields {
    subject: Option<String>,
    from: Option<String>,
    to: Vec<String>,
    cc: Vec<String>,
    reply_to: Vec<String>,
    message_id: Option<String>,
    date: Option<String>,
    preview: Option<String>,
    attachment_count: usize,
}

#[allow(clippy::struct_excessive_bools)] // These booleans mirror independent IMAP flags.
struct SummaryFlagState {
    seen: bool,
    answered: bool,
    flagged: bool,
    deleted: bool,
    draft: bool,
}

fn summary_headers(message: Option<&ParsedMessage<'_>>, raw: Option<&[u8]>) -> Vec<MessageHeader> {
    message
        .zip(raw)
        .map(|(message, raw)| message_headers(message, raw))
        .unwrap_or_default()
}

fn summary_fields(message: Option<&ParsedMessage<'_>>) -> SummaryFields {
    let Some(message) = message else {
        return SummaryFields::default();
    };
    SummaryFields {
        subject: message.subject().map(str::to_string),
        from: message.from().and_then(|a| a.first()).map(format_addr),
        to: message.to().map(format_addresses).unwrap_or_default(),
        cc: message.cc().map(format_addresses).unwrap_or_default(),
        reply_to: message.reply_to().map(format_addresses).unwrap_or_default(),
        message_id: message.message_id().map(str::to_string),
        date: message.date().map(mail_parser::DateTime::to_rfc3339),
        preview: message_preview(message),
        attachment_count: message.attachment_count(),
    }
}

fn message_preview(message: &ParsedMessage<'_>) -> Option<String> {
    message
        .body_text(0)
        .map(|text| text.chars().take(180).collect::<String>())
        .filter(|value| !value.trim().is_empty())
}

fn summary_flag_state(flags: &[String]) -> SummaryFlagState {
    SummaryFlagState {
        seen: has_flag(flags, "\\Seen"),
        answered: has_flag(flags, "\\Answered"),
        flagged: has_flag(flags, "\\Flagged"),
        deleted: has_flag(flags, "\\Deleted"),
        draft: has_flag(flags, "\\Draft"),
    }
}

fn has_flag(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|value| value.eq_ignore_ascii_case(flag))
}

#[cfg(test)]
pub(crate) fn body_from_raw(uid: u32, raw: &[u8], include_raw: bool) -> MessageBody {
    body_from_raw_with_options(
        uid,
        raw,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw,
            crypto_verification: None,
            crypto_decryption: None,
        },
    )
}

pub(crate) fn body_from_raw_with_options(
    uid: u32,
    raw: &[u8],
    options: &BodyOptions,
) -> MessageBody {
    let raw_string = if options.include_raw {
        String::from_utf8_lossy(raw).into_owned()
    } else {
        String::new()
    };
    let initial_crypto = inspect_raw_message_crypto(raw, options.crypto_verification.as_ref());
    let has_decryption_material = options
        .crypto_decryption
        .as_ref()
        .is_some_and(|options| !options.materials.is_empty());
    let decrypt_attempt = if initial_crypto.encrypted || has_decryption_material {
        match decrypt_raw_message_crypto(
            raw,
            options.crypto_decryption.as_ref(),
            options.crypto_verification.as_ref(),
        ) {
            Ok(Some(message)) => Some(Ok(message)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    } else {
        None
    };
    let decrypted_raw = decrypt_attempt
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .map(|message| rewrap_decrypted_entity(raw, &message.raw));
    let protected_raw = decrypted_raw.as_deref().unwrap_or(raw);
    let opaque_raw = unwrap_opaque_signature(protected_raw);
    let parse_raw = opaque_raw.as_deref().unwrap_or(protected_raw);
    let parsed = MessageParser::default().parse(parse_raw);
    let Some(message) = parsed else {
        return empty_message_body(uid, raw_string);
    };
    let parsed_crypto = inspect_message_crypto(&message, options.crypto_verification.as_ref());
    let mut crypto = if initial_crypto.protocol.is_some()
        || initial_crypto.signed
        || initial_crypto.encrypted
    {
        initial_crypto
    } else if parsed_crypto.protocol.is_some() || parsed_crypto.signed || parsed_crypto.encrypted {
        parsed_crypto.clone()
    } else {
        inspect_raw_message_crypto(raw, options.crypto_verification.as_ref())
    };
    match decrypt_attempt {
        Some(Ok(decrypted_message)) => {
            let mut decrypted_crypto = crate::crypto::effective_decrypted_status(
                inspect_raw_message_crypto(protected_raw, options.crypto_verification.as_ref()),
                &decrypted_message.status,
            );
            if decrypted_crypto.protocol.is_none()
                && !decrypted_crypto.signed
                && !decrypted_crypto.encrypted
            {
                decrypted_crypto = parsed_crypto;
            }
            if decrypted_crypto.protocol.is_none() {
                decrypted_crypto.protocol = decrypted_message.status.protocol;
            }
            decrypted_crypto.encrypted = true;
            decrypted_crypto
                .errors
                .extend(decrypted_message.status.errors);
            crypto = decrypted_crypto;
        }
        Some(Err(error)) => {
            crypto.errors.push(error.to_string());
        }
        None => {}
    }
    let headers = message_headers(&message, parse_raw);
    let list_unsubscribe = list_unsubscribe_targets(&headers);
    let list_unsubscribe_post = header_value(&headers, "List-Unsubscribe-Post");
    let text_parts = message_text_parts(&message);
    let html_parts = message_html_parts(&message);
    let attachments = message_attachments(&message);
    let text = text_parts.first().cloned();
    let html = html_parts.first().cloned();
    MessageBody {
        uid,
        subject: message.subject().map(str::to_string),
        from: message.from().and_then(|a| a.first()).map(format_addr),
        to: message.to().map(format_addresses).unwrap_or_default(),
        cc: message.cc().map(format_addresses).unwrap_or_default(),
        reply_to: message.reply_to().map(format_addresses).unwrap_or_default(),
        message_id: message.message_id().map(str::to_string),
        in_reply_to: header_text_list(message.in_reply_to()),
        references: header_text_list(message.references()),
        headers,
        list_unsubscribe,
        list_unsubscribe_post,
        date: message.date().map(mail_parser::DateTime::to_rfc3339),
        text,
        html,
        text_parts,
        html_parts,
        attachments,
        crypto,
        raw: raw_string,
    }
}

/// The message carried inside an opaque S/MIME signature, if `raw` is one.
fn unwrap_opaque_signature(raw: &[u8]) -> Option<Vec<u8>> {
    crate::crypto::opaque_signed_content(raw).map(|content| rewrap_decrypted_entity(raw, &content))
}

fn rewrap_decrypted_entity(original_raw: &[u8], decrypted_entity: &[u8]) -> Vec<u8> {
    let (headers, _) = split_raw_headers_body(original_raw);
    let mut raw = envelope_headers_only(headers);
    if !raw.ends_with(b"\r\n") && !raw.is_empty() {
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(decrypted_entity);
    raw
}

fn envelope_headers_only(headers: &[u8]) -> Vec<u8> {
    let normalized = String::from_utf8_lossy(headers).replace("\r\n", "\n");
    let mut envelope = Vec::new();
    let mut current_name = String::new();
    let mut current_lines: Vec<String> = Vec::new();

    let flush = |name: &str, lines: &mut Vec<String>, envelope: &mut Vec<u8>| {
        if lines.is_empty() {
            return;
        }
        if is_mime_entity_header(name) {
            lines.clear();
        } else {
            for line in lines.drain(..) {
                envelope.extend_from_slice(line.as_bytes());
                envelope.extend_from_slice(b"\r\n");
            }
        }
    };

    for line in normalized.split('\n') {
        if line.starts_with(' ') || line.starts_with('\t') {
            current_lines.push(line.to_string());
            continue;
        }
        flush(&current_name, &mut current_lines, &mut envelope);
        current_name = line
            .split_once(':')
            .map(|(name, _)| name.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !line.is_empty() {
            current_lines.push(line.to_string());
        }
    }
    flush(&current_name, &mut current_lines, &mut envelope);
    envelope
}

fn is_mime_entity_header(name: &str) -> bool {
    matches!(
        name,
        "mime-version"
            | "content-type"
            | "content-transfer-encoding"
            | "content-disposition"
            | "content-description"
            | "content-id"
            | "content-language"
            | "content-location"
    )
}

fn split_raw_headers_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(index) = find_raw_bytes(raw, b"\r\n\r\n") {
        (&raw[..index], &raw[index + 4..])
    } else if let Some(index) = find_raw_bytes(raw, b"\n\n") {
        (&raw[..index], &raw[index + 2..])
    } else {
        (raw, &[])
    }
}

fn find_raw_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn empty_message_body(uid: u32, raw: String) -> MessageBody {
    MessageBody {
        uid,
        subject: None,
        from: None,
        to: Vec::new(),
        cc: Vec::new(),
        reply_to: Vec::new(),
        message_id: None,
        in_reply_to: Vec::new(),
        references: Vec::new(),
        headers: Vec::new(),
        list_unsubscribe: Vec::new(),
        list_unsubscribe_post: None,
        date: None,
        text: None,
        html: None,
        text_parts: Vec::new(),
        html_parts: Vec::new(),
        attachments: Vec::new(),
        crypto: MessageCryptoStatus::default(),
        raw,
    }
}

fn message_attachments(message: &ParsedMessage<'_>) -> Vec<AttachmentInfo> {
    message
        .attachments()
        .enumerate()
        .map(|(index, part)| AttachmentInfo {
            index,
            filename: part.attachment_name().map(ToOwned::to_owned),
            content_type: part_content_type(part),
            content_id: part.content_id().map(ToOwned::to_owned),
            size: part.len(),
            inline: part
                .content_disposition()
                .is_some_and(|disposition| disposition.ctype().eq_ignore_ascii_case("inline")),
        })
        .collect()
}

fn part_content_type(part: &mail_parser::MessagePart<'_>) -> Option<String> {
    part.content_type()
        .map(|content_type| match content_type.subtype() {
            Some(subtype) => format!("{}/{}", content_type.ctype(), subtype),
            None => content_type.ctype().to_string(),
        })
}

fn message_text_parts(message: &ParsedMessage<'_>) -> Vec<String> {
    message
        .text_bodies()
        .filter_map(|part| match &part.body {
            PartType::Text(value) => Some(value.to_string()),
            _ => None,
        })
        .collect()
}

fn message_html_parts(message: &ParsedMessage<'_>) -> Vec<String> {
    message
        .html_bodies()
        .filter_map(|part| match &part.body {
            PartType::Html(value) => Some(value.to_string()),
            _ => None,
        })
        .collect()
}

/// Returns the message whose attachment indices [`body_from_raw_with_options`]
/// reports: decrypted when key material is supplied, and without the wrapper
/// of an opaque S/MIME signature.
pub(crate) fn attachment_source_message<'a>(
    raw: &'a [u8],
    decryption: Option<&CryptoDecryptionOptions>,
) -> Result<Cow<'a, [u8]>, MailJniError> {
    let source = match decrypt_raw_message_crypto(raw, decryption, None)? {
        Some(message) => Cow::Owned(rewrap_decrypted_entity(raw, &message.raw)),
        None => Cow::Borrowed(raw),
    };
    Ok(unwrap_opaque_signature(&source).map_or(source, Cow::Owned))
}

pub(crate) fn attachment_from_raw(
    uid: u32,
    raw: &[u8],
    index: usize,
) -> Result<AttachmentData, MailJniError> {
    let attachment = attachment_bytes_from_raw(raw, index)?;
    Ok(AttachmentData {
        uid,
        index,
        filename: attachment.filename,
        content_type: attachment.content_type,
        content_id: attachment.content_id,
        size: attachment.content.len(),
        inline: attachment.inline,
        base64: base64::prelude::BASE64_STANDARD.encode(attachment.content),
    })
}

pub(crate) fn attachment_chunk_from_raw(
    uid: u32,
    raw: &[u8],
    index: usize,
    offset: usize,
    length: usize,
) -> Result<AttachmentChunk, MailJniError> {
    if length == 0 {
        return Err(MailJniError::InvalidRequest(
            "length must be greater than zero".to_string(),
        ));
    }
    let attachment = attachment_bytes_from_raw(raw, index)?;
    let size = attachment.content.len();
    let start = offset.min(size);
    let end = start.saturating_add(length).min(size);
    let chunk = &attachment.content[start..end];
    Ok(AttachmentChunk {
        uid,
        index,
        filename: attachment.filename,
        content_type: attachment.content_type,
        content_id: attachment.content_id,
        size,
        inline: attachment.inline,
        offset: start,
        length: chunk.len(),
        eof: end >= size,
        base64: base64::prelude::BASE64_STANDARD.encode(chunk),
    })
}

struct ParsedAttachment {
    filename: Option<String>,
    content_type: Option<String>,
    content_id: Option<String>,
    inline: bool,
    content: Vec<u8>,
}

fn attachment_bytes_from_raw(raw: &[u8], index: usize) -> Result<ParsedAttachment, MailJniError> {
    let message = MessageParser::default().parse(raw).ok_or_else(|| {
        MailJniError::InvalidRequest("message MIME could not be parsed".to_string())
    })?;
    let part = message
        .attachments()
        .nth(index)
        .ok_or(MailJniError::NotFound)?;
    Ok(ParsedAttachment {
        filename: part.attachment_name().map(ToOwned::to_owned),
        content_type: part
            .content_type()
            .map(|content_type| match content_type.subtype() {
                Some(subtype) => format!("{}/{}", content_type.ctype(), subtype),
                None => content_type.ctype().to_string(),
            }),
        content_id: part.content_id().map(ToOwned::to_owned),
        inline: part
            .content_disposition()
            .is_some_and(|disposition| disposition.ctype().eq_ignore_ascii_case("inline")),
        content: part.contents().to_vec(),
    })
}

pub(crate) fn ensure_attachment_size(
    size: usize,
    max_attachment_bytes: usize,
) -> Result<(), MailJniError> {
    if size > max_attachment_bytes {
        Err(MailJniError::InvalidRequest(format!(
            "attachment size {size} exceeds maxAttachmentBytes {max_attachment_bytes}"
        )))
    } else {
        Ok(())
    }
}

pub(crate) fn ensure_send_attachment_limits(
    request: &SendRequest,
    max_attachment_bytes: usize,
) -> Result<(), MailJniError> {
    for attachment in &request.attachments {
        let estimated = attachment_content_len(attachment)?;
        ensure_attachment_size(estimated, max_attachment_bytes)?;
    }
    Ok(())
}

fn attachment_content_len(attachment: &MailAttachment) -> Result<usize, MailJniError> {
    match attachment_source(attachment)? {
        AttachmentSource::Base64(value) => decoded_base64_len(value),
        AttachmentSource::Path(path) => {
            let size = open_attachment_file(path)?
                .metadata()
                .map_err(|e| {
                    MailJniError::InvalidRequest(format!(
                        "could not read attachment path metadata: {e}"
                    ))
                })?
                .len();
            usize::try_from(size).map_err(|_| {
                MailJniError::InvalidRequest(
                    "attachment size exceeds this platform's addressable memory".to_string(),
                )
            })
        }
    }
}

enum AttachmentSource<'a> {
    Base64(&'a str),
    Path(&'a str),
}

fn attachment_source(attachment: &MailAttachment) -> Result<AttachmentSource<'_>, MailJniError> {
    let base64 = attachment.base64.as_deref();
    let path = attachment
        .path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    match (base64, path) {
        (Some(value), None) => Ok(AttachmentSource::Base64(value)),
        (None, Some(value)) => Ok(AttachmentSource::Path(value)),
        _ => Err(MailJniError::InvalidRequest(
            "attachment requires exactly one of base64 or path".to_string(),
        )),
    }
}

pub(super) fn attachment_content_bytes(
    attachment: &MailAttachment,
) -> Result<Vec<u8>, MailJniError> {
    match attachment_source(attachment)? {
        AttachmentSource::Base64(value) => base64::prelude::BASE64_STANDARD
            .decode(value)
            .map_err(|e| MailJniError::InvalidRequest(e.to_string())),
        AttachmentSource::Path(path) => {
            let mut file = open_attachment_file(path)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|e| {
                MailJniError::InvalidRequest(format!("could not read attachment path: {e}"))
            })?;
            Ok(bytes)
        }
    }
}

fn open_attachment_file(path: &str) -> Result<File, MailJniError> {
    if path.contains('\0') {
        return Err(MailJniError::InvalidRequest(
            "attachment path must not contain NUL".to_string(),
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    #[cfg(not(unix))]
    reject_attachment_symlink(path)?;
    let file = options.open(path).map_err(|e| {
        MailJniError::InvalidRequest(format!("could not open attachment path: {e}"))
    })?;
    let metadata = file.metadata().map_err(|e| {
        MailJniError::InvalidRequest(format!("could not read attachment path metadata: {e}"))
    })?;
    if !metadata.is_file() {
        return Err(MailJniError::InvalidRequest(
            "attachment path must be a regular file".to_string(),
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn reject_attachment_symlink(path: &str) -> Result<(), MailJniError> {
    let link_metadata = std::fs::symlink_metadata(path).map_err(|e| {
        MailJniError::InvalidRequest(format!("could not read attachment path metadata: {e}"))
    })?;
    if link_metadata.file_type().is_symlink() {
        return Err(MailJniError::InvalidRequest(
            "attachment path must not be a symbolic link".to_string(),
        ));
    }
    Ok(())
}

fn decoded_base64_len(value: &str) -> Result<usize, MailJniError> {
    let len = value.len();
    if !len.is_multiple_of(4) {
        return Err(MailJniError::InvalidRequest(
            "attachment base64 length must be a multiple of 4".to_string(),
        ));
    }
    let padding = value
        .as_bytes()
        .iter()
        .rev()
        .take_while(|byte| **byte == b'=')
        .count()
        .min(2);
    Ok((len / 4) * 3 - padding)
}

fn format_addr(addr: &mail_parser::Addr<'_>) -> String {
    match (&addr.name, &addr.address) {
        (Some(name), Some(address)) => format!("{} <{address}>", quoted_display_name(name)),
        (_, Some(address)) => address.to_string(),
        (Some(name), None) => name.to_string(),
        (None, None) => String::new(),
    }
}

/// Quotes a display name that is not a plain RFC 5322 phrase, so the result
/// can be parsed again as a recipient.
fn quoted_display_name(name: &str) -> Cow<'_, str> {
    if !name.contains(['(', ')', '<', '>', '[', ']', ':', ';', '@', '\\', ',', '"']) {
        return Cow::Borrowed(name);
    }
    let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
    Cow::Owned(format!("\"{escaped}\""))
}

fn format_addresses(addresses: &mail_parser::Address<'_>) -> Vec<String> {
    match addresses {
        mail_parser::Address::List(values) => values.iter().map(format_addr).collect(),
        mail_parser::Address::Group(groups) => groups
            .iter()
            .flat_map(|group| group.addresses.iter().map(format_addr))
            .collect(),
    }
}

pub(crate) fn sender_policy_identities(raw: &[u8]) -> (Vec<String>, Vec<String>) {
    let Some(message) = MessageParser::default().parse(raw) else {
        return (Vec::new(), Vec::new());
    };
    let Some(from) = message.from() else {
        return (Vec::new(), Vec::new());
    };
    let mut contacts = Vec::new();
    let mut domains = Vec::new();
    collect_sender_policy_identities(from, &mut contacts, &mut domains);
    (contacts, domains)
}

fn collect_sender_policy_identities(
    addresses: &mail_parser::Address<'_>,
    contacts: &mut Vec<String>,
    domains: &mut Vec<String>,
) {
    match addresses {
        mail_parser::Address::List(values) => {
            for addr in values {
                push_sender_address(addr.address.as_deref(), contacts, domains);
            }
        }
        mail_parser::Address::Group(groups) => {
            for group in groups {
                for addr in &group.addresses {
                    push_sender_address(addr.address.as_deref(), contacts, domains);
                }
            }
        }
    }
}

fn push_sender_address(
    address: Option<&str>,
    contacts: &mut Vec<String>,
    domains: &mut Vec<String>,
) {
    let Some(address) = address.map(str::trim).filter(|value| !value.is_empty()) else {
        return;
    };
    let contact = address.to_ascii_lowercase();
    if !contacts.iter().any(|existing| existing == &contact) {
        contacts.push(contact.clone());
    }
    let Some((_local, domain)) = contact.rsplit_once('@') else {
        return;
    };
    let domain = domain.trim_start_matches('@').to_string();
    if !domain.is_empty() && !domains.iter().any(|existing| existing == &domain) {
        domains.push(domain);
    }
}

fn header_text_list(value: &mail_parser::HeaderValue<'_>) -> Vec<String> {
    value
        .as_text_list()
        .map(|values| values.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}
