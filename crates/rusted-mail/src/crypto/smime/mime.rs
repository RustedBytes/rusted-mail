//! S/MIME MIME entity extraction, wrapping, and content detection.

use super::*;

pub(super) struct ProtectedEntity {
    pub(super) envelope_headers: Vec<u8>,
    pub(super) protected_bytes: Vec<u8>,
}

impl ProtectedEntity {
    pub(super) fn from_raw(raw: &[u8]) -> Self {
        let (headers, body) = split_headers_body(raw);
        let (envelope_headers, entity_headers) = partition_headers(headers);
        let protected_bytes = if entity_headers.is_empty() {
            body.to_vec()
        } else {
            let mut bytes = entity_headers;
            bytes.extend_from_slice(b"\r\n");
            bytes.extend_from_slice(body);
            bytes
        };
        Self {
            envelope_headers,
            protected_bytes,
        }
    }

    pub(super) fn wrap(self, protected_body: &[u8]) -> Vec<u8> {
        let mut raw = self.envelope_headers;
        if !raw.ends_with(b"\r\n") && !raw.is_empty() {
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(protected_body);
        raw
    }
}

pub(super) fn split_headers_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(index) = find_bytes(raw, b"\r\n\r\n") {
        (&raw[..index], &raw[index + 4..])
    } else if let Some(index) = find_bytes(raw, b"\n\n") {
        (&raw[..index], &raw[index + 2..])
    } else {
        (raw, &[])
    }
}

pub(super) fn partition_headers(headers: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let normalized = String::from_utf8_lossy(headers).replace("\r\n", "\n");
    let mut envelope = Vec::new();
    let mut entity = Vec::new();
    let mut current_name = String::new();
    let mut current_lines: Vec<String> = Vec::new();

    let flush =
        |name: &str, lines: &mut Vec<String>, envelope: &mut Vec<u8>, entity: &mut Vec<u8>| {
            if lines.is_empty() {
                return;
            }
            let target = if is_entity_header(name) {
                entity
            } else {
                envelope
            };
            for line in lines.drain(..) {
                target.extend_from_slice(line.as_bytes());
                target.extend_from_slice(b"\r\n");
            }
        };

    for line in normalized.split('\n') {
        if line.starts_with(' ') || line.starts_with('\t') {
            current_lines.push(line.to_string());
            continue;
        }
        flush(
            &current_name,
            &mut current_lines,
            &mut envelope,
            &mut entity,
        );
        current_name = line
            .split_once(':')
            .map(|(name, _)| name.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !line.is_empty() {
            current_lines.push(line.to_string());
        }
    }
    flush(
        &current_name,
        &mut current_lines,
        &mut envelope,
        &mut entity,
    );
    (envelope, entity)
}

pub(super) fn is_entity_header(name: &str) -> bool {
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

pub(super) fn extract_detached_signature(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (headers, body) = split_headers_body(raw);
    let headers_text = String::from_utf8_lossy(headers).to_ascii_lowercase();
    if is_smime_detached_signed_headers(&headers_text) {
        let boundary = boundary_from_headers(headers)?;
        let parts = multipart_parts(body, &boundary);
        if parts.len() < 2 {
            return None;
        }
        let signed_data = strip_one_trailing_crlf(parts[0]).to_vec();
        let signature_b64 = String::from_utf8_lossy(part_body(parts[1]))
            .chars()
            .filter(|value| !value.is_whitespace())
            .collect::<String>();
        let signature_der = base64::engine::general_purpose::STANDARD
            .decode(signature_b64.as_bytes())
            .ok()?;
        return Some((signed_data, signature_der));
    }

    if headers_text.contains("content-type: multipart/")
        && let Some(boundary) = boundary_from_headers(headers)
    {
        for part in multipart_parts(body, &boundary) {
            if let Some(signature) = extract_detached_signature(part) {
                return Some(signature);
            }
        }
    }

    None
}

pub(super) fn extract_opaque_signed_data(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (headers, body) = split_headers_body(raw);
    let headers_text = String::from_utf8_lossy(headers).to_ascii_lowercase();
    if is_smime_opaque_signed_headers(&headers_text) {
        let encoded = String::from_utf8_lossy(body)
            .chars()
            .filter(|value| !value.is_whitespace())
            .collect::<String>();
        let signature_der = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .ok()?;
        return opaque_signed_data_to_detached(&signature_der);
    }

    if headers_text.contains("content-type: multipart/")
        && let Some(boundary) = boundary_from_headers(headers)
    {
        for part in multipart_parts(body, &boundary) {
            if let Some(signature) = extract_opaque_signed_data(part) {
                return Some(signature);
            }
        }
    }

    None
}

pub(super) fn extract_enveloped_data(raw: &[u8]) -> Option<Vec<u8>> {
    let (headers, body) = split_headers_body(raw);
    let headers_text = String::from_utf8_lossy(headers).to_ascii_lowercase();
    if is_smime_enveloped_headers(&headers_text) {
        let encoded = String::from_utf8_lossy(body)
            .chars()
            .filter(|value| !value.is_whitespace())
            .collect::<String>();
        return base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .ok();
    }

    if headers_text.contains("content-type: multipart/")
        && let Some(boundary) = boundary_from_headers(headers)
    {
        for part in multipart_parts(body, &boundary) {
            if let Some(enveloped) = extract_enveloped_data(part) {
                return Some(enveloped);
            }
        }
    }

    None
}

pub(super) fn is_smime_enveloped_headers(headers: &str) -> bool {
    (headers.contains("application/pkcs7-mime") || headers.contains("application/x-pkcs7-mime"))
        && (headers.contains("smime-type=enveloped-data")
            || headers.contains("smime-type=\"enveloped-data\"")
            || headers.contains("smime-type=authenveloped-data")
            || headers.contains("smime-type=\"authenveloped-data\""))
}

pub(super) fn is_smime_detached_signed_headers(headers: &str) -> bool {
    headers.contains("content-type: multipart/signed")
        && (headers.contains("protocol=\"application/pkcs7-signature\"")
            || headers.contains("protocol=application/pkcs7-signature")
            || headers.contains("protocol=\"application/x-pkcs7-signature\"")
            || headers.contains("protocol=application/x-pkcs7-signature"))
}

pub(super) fn is_smime_opaque_signed_headers(headers: &str) -> bool {
    (headers.contains("application/pkcs7-mime") || headers.contains("application/x-pkcs7-mime"))
        && (headers.contains("smime-type=signed-data")
            || headers.contains("smime-type=\"signed-data\""))
}

pub(super) fn decrypted_status(plain: &[u8]) -> MessageCryptoStatus {
    let (headers, _) = split_headers_body(plain);
    let headers = String::from_utf8_lossy(headers).to_ascii_lowercase();
    let signed = (headers.contains("content-type: multipart/signed")
        && (headers.contains("protocol=\"application/pkcs7-signature\"")
            || headers.contains("protocol=application/pkcs7-signature")
            || headers.contains("protocol=\"application/x-pkcs7-signature\"")
            || headers.contains("protocol=application/x-pkcs7-signature")))
        || ((headers.contains("content-type: application/pkcs7-mime")
            || headers.contains("content-type: application/x-pkcs7-mime"))
            && (headers.contains("smime-type=signed-data")
                || headers.contains("smime-type=\"signed-data\"")));

    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed,
        encrypted: true,
        signature_status: if signed {
            CryptoSignatureStatus::UnknownKey
        } else {
            CryptoSignatureStatus::NotSigned
        },
        trust_status: if signed {
            CryptoTrustStatus::Unverified
        } else {
            CryptoTrustStatus::NotSigned
        },
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: Vec::new(),
        errors: Vec::new(),
    }
}

pub(super) fn opaque_signed_data_to_detached(signature_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let content_info = ContentInfo::from_der(signature_der).ok()?;
    if content_info.content_type != ID_SIGNED_DATA {
        return None;
    }
    let signed_data_der = content_info.content.to_der().ok()?;
    let mut signed_data = SignedData::from_der(signed_data_der.as_slice()).ok()?;
    if signed_data.encap_content_info.econtent_type != ID_DATA {
        return None;
    }
    let signed_content = signed_data
        .encap_content_info
        .econtent
        .as_ref()?
        .decode_as::<OctetString>()
        .ok()?
        .as_bytes()
        .to_vec();
    signed_data.encap_content_info.econtent = None;
    let detached_signed_data_der = signed_data.to_der().ok()?;
    let detached_content_ref = AnyRef::try_from(detached_signed_data_der.as_slice()).ok()?;
    let detached_content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::from(detached_content_ref),
    };
    let detached_signature_der = detached_content_info.to_der().ok()?;
    Some((signed_content, detached_signature_der))
}

pub(super) fn boundary_from_headers(headers: &[u8]) -> Option<String> {
    let value = String::from_utf8_lossy(headers)
        .replace("\r\n ", " ")
        .replace("\r\n\t", " ")
        .replace('\n', " ");
    let lower = value.to_ascii_lowercase();
    let start = lower.find("boundary=")? + "boundary=".len();
    let rest = &value[start..];
    if let Some(rest) = rest.strip_prefix('"') {
        Some(rest.split('"').next()?.to_string())
    } else {
        Some(
            rest.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string(),
        )
    }
}

pub(super) fn multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let marker = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let Some(mut cursor) = find_bytes(body, &marker).map(|index| index + marker.len()) else {
        return parts;
    };

    loop {
        if body.get(cursor..cursor + 2) == Some(b"--") {
            break;
        }
        if body.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else if body.get(cursor..cursor + 1) == Some(b"\n") {
            cursor += 1;
        }
        let Some(next) = find_bytes(&body[cursor..], &marker).map(|index| cursor + index) else {
            break;
        };
        parts.push(&body[cursor..next]);
        cursor = next + marker.len();
    }
    parts
}

pub(super) fn part_body(part: &[u8]) -> &[u8] {
    let (_, body) = split_headers_body(part);
    strip_one_trailing_crlf(body)
}

pub(super) fn strip_one_trailing_crlf(bytes: &[u8]) -> &[u8] {
    if bytes.ends_with(b"\r\n") {
        &bytes[..bytes.len() - 2]
    } else if bytes.ends_with(b"\n") {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    }
}

pub(super) fn wrap_base64(value: &str, width: usize) -> String {
    let mut out = String::with_capacity(value.len() + (value.len() / width + 1) * 2);
    for chunk in value.as_bytes().chunks(width) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 output is utf8"));
        out.push_str("\r\n");
    }
    out
}

pub(super) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[allow(clippy::needless_pass_by_value)] // Matches Result::map_err's callback shape.
pub(super) fn map_smime_error(error: SmimeError) -> MailJniError {
    MailJniError::Crypto(error.to_string())
}

pub(super) fn is_unknown_key_error(error: &str) -> bool {
    error.contains("trust anchor")
        || error.contains("certificate chain error")
        || error.contains("signer cert not found")
}
