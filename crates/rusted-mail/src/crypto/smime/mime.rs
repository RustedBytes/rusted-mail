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

const SIGNATURE_PROTOCOLS: &[&str] = &[
    "application/pkcs7-signature",
    "application/x-pkcs7-signature",
];

pub(super) fn extract_signed_entity(
    raw: &[u8],
    message: &mail_parser::Message<'_>,
) -> Option<mime_tree::SignedEntity> {
    mime_tree::detached_signature(raw, message, SIGNATURE_PROTOCOLS)
        .and_then(|mut entity| {
            entity.signature = cms_der(entity.signature)?;
            Some(entity)
        })
        .or_else(|| extract_opaque_signed_data(message))
}

pub(super) fn extract_opaque_signed_data(
    message: &mail_parser::Message<'_>,
) -> Option<mime_tree::SignedEntity> {
    let (body, covers_message) = mime_tree::pkcs7_mime(message, &["signed-data"])?;
    let (signed_content, signature) = opaque_signed_data_to_detached(&cms_der(body)?)?;
    Some(mime_tree::SignedEntity {
        signed_content,
        signature,
        covers_message,
    })
}

pub(super) fn extract_enveloped_data(raw: &[u8]) -> Option<Vec<u8>> {
    let message = mime_tree::parse(raw)?;
    let (body, _) = mime_tree::pkcs7_mime(&message, &["enveloped-data", "authenveloped-data"])?;
    cms_der(body)
}

/// Returns CMS bytes, also accepting base64 text whose transfer encoding was
/// not declared.
fn cms_der(body: Vec<u8>) -> Option<Vec<u8>> {
    const DER_SEQUENCE: u8 = 0x30;
    if body.first() == Some(&DER_SEQUENCE) {
        return Some(body);
    }
    let encoded: Vec<u8> = body
        .into_iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
}

/// AES-CBC `EnvelopedData` carries no integrity check, unlike
/// `AuthEnvelopedData` (RFC 8551 section 6).
pub(super) fn is_unauthenticated_encryption(enveloped_der: &[u8]) -> bool {
    ContentInfo::from_der(enveloped_der)
        .is_ok_and(|content_info| content_info.content_type == ID_ENVELOPED_DATA)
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
