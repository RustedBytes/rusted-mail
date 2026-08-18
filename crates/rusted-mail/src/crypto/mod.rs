use mail_parser::{Message as ParsedMessage, MimeHeaders};

use crate::error::MailJniError;
use crate::models::{
    CryptoDecryptionOptions, CryptoKeyMaterial, CryptoPolicyStatus, CryptoProtocol,
    CryptoSignatureStatus, CryptoTrustStatus, CryptoVerificationOptions, MessageCryptoStatus,
    OutboundCrypto, OutboundCryptoMode,
};

#[cfg(feature = "crypto-openpgp")]
mod openpgp;
#[cfg(feature = "crypto-smime")]
mod smime;

pub(crate) struct ProtectedMessage {
    pub(crate) raw: Vec<u8>,
    pub(crate) status: MessageCryptoStatus,
}

pub(crate) struct DecryptedMessage {
    pub(crate) raw: Vec<u8>,
    pub(crate) status: MessageCryptoStatus,
}

pub(crate) fn protect_outbound(
    raw: Vec<u8>,
    crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    validate_outbound_crypto(crypto)?;
    match crypto.protocol {
        CryptoProtocol::Smime => protect_smime(raw, crypto),
        CryptoProtocol::Openpgp => protect_openpgp(raw, crypto),
    }
}

#[cfg(feature = "crypto-openpgp")]
pub(crate) fn validate_openpgp_public_material(
    material: &CryptoKeyMaterial,
) -> Result<Vec<String>, MailJniError> {
    let cert = openpgp::parse_cert(material)?;
    Ok(vec![cert.fingerprint().to_string()])
}

#[cfg(not(feature = "crypto-openpgp"))]
pub(crate) fn validate_openpgp_public_material(
    material: &CryptoKeyMaterial,
) -> Result<Vec<String>, MailJniError> {
    if material.value.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "OpenPGP public material must not be empty".to_string(),
        ));
    }
    Ok(Vec::new())
}

fn validate_outbound_crypto(crypto: &OutboundCrypto) -> Result<(), MailJniError> {
    match crypto.mode {
        OutboundCryptoMode::Sign if crypto.signer.is_none() => Err(MailJniError::InvalidRequest(
            "crypto signer is required for SIGN".to_string(),
        )),
        OutboundCryptoMode::Encrypt if crypto.recipients.is_empty() => {
            Err(MailJniError::InvalidRequest(
                "at least one crypto recipient is required for ENCRYPT".to_string(),
            ))
        }
        OutboundCryptoMode::SignAndEncrypt if crypto.signer.is_none() => {
            Err(MailJniError::InvalidRequest(
                "crypto signer is required for SIGN_AND_ENCRYPT".to_string(),
            ))
        }
        OutboundCryptoMode::SignAndEncrypt if crypto.recipients.is_empty() => {
            Err(MailJniError::InvalidRequest(
                "at least one crypto recipient is required for SIGN_AND_ENCRYPT".to_string(),
            ))
        }
        _ => Ok(()),
    }
}

#[cfg(feature = "crypto-smime")]
fn protect_smime(raw: Vec<u8>, crypto: &OutboundCrypto) -> Result<ProtectedMessage, MailJniError> {
    smime::protect(raw, crypto)
}

#[cfg(not(feature = "crypto-smime"))]
fn protect_smime(
    _raw: Vec<u8>,
    _crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    Err(MailJniError::Crypto(
        "S/MIME support requires the crypto-smime feature".to_string(),
    ))
}

#[cfg(feature = "crypto-openpgp")]
fn protect_openpgp(
    raw: Vec<u8>,
    crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    openpgp::protect(raw, crypto)
}

#[cfg(not(feature = "crypto-openpgp"))]
fn protect_openpgp(
    _raw: Vec<u8>,
    _crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    Err(MailJniError::Crypto(
        "OpenPGP support requires the crypto-openpgp feature".to_string(),
    ))
}

pub(crate) fn inspect_message_crypto(
    message: &ParsedMessage<'_>,
    verification: Option<&CryptoVerificationOptions>,
) -> MessageCryptoStatus {
    let mut status = detect_message_crypto(message);
    apply_verification_status(&mut status, verification);
    apply_trust_status(&mut status, verification);
    apply_policy_status(&mut status, verification);
    status
}

pub(crate) fn inspect_raw_message_crypto(
    raw: &[u8],
    verification: Option<&CryptoVerificationOptions>,
) -> MessageCryptoStatus {
    let mut status = detect_raw_message_crypto(raw);
    #[cfg(feature = "crypto-openpgp")]
    if status.protocol == Some(CryptoProtocol::Openpgp)
        && status.signed
        && let Some(options) = verification
        && !options.materials.is_empty()
    {
        let mut verified = openpgp::verify_raw(raw, options);
        apply_trust_status(&mut verified, verification);
        apply_policy_status(&mut verified, verification);
        return verified;
    }
    #[cfg(feature = "crypto-smime")]
    if status.protocol == Some(CryptoProtocol::Smime)
        && status.signed
        && let Some(options) = verification
        && !options.materials.is_empty()
    {
        let mut verified = smime::verify_raw(raw, options);
        apply_trust_status(&mut verified, verification);
        apply_policy_status(&mut verified, verification);
        return verified;
    }
    apply_verification_status(&mut status, verification);
    apply_trust_status(&mut status, verification);
    apply_policy_status(&mut status, verification);
    status
}

pub(crate) fn decrypt_raw_message_crypto(
    raw: &[u8],
    options: Option<&CryptoDecryptionOptions>,
) -> Result<Option<DecryptedMessage>, MailJniError> {
    let Some(options) = options else {
        return Ok(None);
    };
    if options.materials.is_empty() {
        return Ok(None);
    }
    let status = detect_raw_message_crypto(raw);
    if status.encrypted {
        return match status.protocol {
            Some(CryptoProtocol::Openpgp) => decrypt_openpgp(raw, options).map(Some),
            Some(CryptoProtocol::Smime) => decrypt_smime(raw, options).map(Some),
            None => Ok(None),
        };
    }

    #[cfg(feature = "crypto-openpgp")]
    if openpgp::contains_encrypted_message(raw) {
        return decrypt_openpgp(raw, options).map(Some);
    }

    #[cfg(feature = "crypto-smime")]
    if smime::contains_enveloped_data(raw) {
        return decrypt_smime(raw, options).map(Some);
    }

    Ok(None)
}

#[cfg(feature = "crypto-openpgp")]
fn decrypt_openpgp(
    raw: &[u8],
    options: &CryptoDecryptionOptions,
) -> Result<DecryptedMessage, MailJniError> {
    openpgp::decrypt_raw(raw, options)
}

#[cfg(not(feature = "crypto-openpgp"))]
fn decrypt_openpgp(
    _raw: &[u8],
    _options: &CryptoDecryptionOptions,
) -> Result<DecryptedMessage, MailJniError> {
    Err(MailJniError::Crypto(
        "OpenPGP support requires the crypto-openpgp feature".to_string(),
    ))
}

#[cfg(feature = "crypto-smime")]
fn decrypt_smime(
    raw: &[u8],
    options: &CryptoDecryptionOptions,
) -> Result<DecryptedMessage, MailJniError> {
    smime::decrypt_raw(raw, options)
}

#[cfg(not(feature = "crypto-smime"))]
fn decrypt_smime(
    _raw: &[u8],
    _options: &CryptoDecryptionOptions,
) -> Result<DecryptedMessage, MailJniError> {
    Err(MailJniError::Crypto(
        "S/MIME support requires the crypto-smime feature".to_string(),
    ))
}

fn apply_verification_status(
    status: &mut MessageCryptoStatus,
    verification: Option<&CryptoVerificationOptions>,
) {
    if !status.signed {
        return;
    }
    if verification.is_some_and(|options| !options.materials.is_empty()) {
        status.signature_status = CryptoSignatureStatus::Unsupported;
        status.errors.push(
            "signature verification is not implemented for detected protected message".to_string(),
        );
    } else {
        status.signature_status = CryptoSignatureStatus::UnknownKey;
    }
}

fn apply_trust_status(
    status: &mut MessageCryptoStatus,
    verification: Option<&CryptoVerificationOptions>,
) {
    if !status.signed {
        status.trust_status = CryptoTrustStatus::NotSigned;
        return;
    }
    if status.signature_status != CryptoSignatureStatus::Valid {
        status.trust_status = CryptoTrustStatus::Unverified;
        return;
    }
    let Some(verification) = verification else {
        status.trust_status = CryptoTrustStatus::Unknown;
        return;
    };
    if signer_matches_any(&status.signer_ids, &verification.rejected_signer_ids) {
        status.trust_status = CryptoTrustStatus::Rejected;
        return;
    }
    if verification.trusted_signer_ids.is_empty() {
        status.trust_status = CryptoTrustStatus::Unknown;
        return;
    }
    let matched = signer_matches_any(&status.signer_ids, &verification.trusted_signer_ids);
    status.trust_status = if matched {
        CryptoTrustStatus::Trusted
    } else {
        CryptoTrustStatus::Untrusted
    };
}

fn signer_matches_any(signer_ids: &[String], expected_ids: &[String]) -> bool {
    signer_ids.iter().any(|signer_id| {
        expected_ids
            .iter()
            .any(|expected| trust_ids_match(signer_id, expected))
    })
}

fn trust_ids_match(signer_id: &str, trusted_id: &str) -> bool {
    let signer_id = signer_id.trim();
    let trusted_id = trusted_id.trim();
    if signer_id.eq_ignore_ascii_case(trusted_id) {
        return true;
    }
    let Some((signer_namespace, signer_fingerprint)) = normalized_fingerprint_id(signer_id) else {
        return false;
    };
    let Some((trusted_namespace, trusted_fingerprint)) = normalized_fingerprint_id(trusted_id)
    else {
        return false;
    };
    if signer_fingerprint != trusted_fingerprint {
        return false;
    }
    // Signer ids reported by the verifiers may carry a namespace prefix
    // (S/MIME certificate hashes) or be bare hex (OpenPGP fingerprints), so a
    // bare fingerprint matches any namespace with the same hex value.
    match (signer_namespace, trusted_namespace) {
        (Some(signer_namespace), Some(trusted_namespace)) => signer_namespace == trusted_namespace,
        _ => true,
    }
}

fn normalized_fingerprint_id(value: &str) -> Option<(Option<&'static str>, String)> {
    let value = value.trim().to_ascii_lowercase();
    if let Some(fingerprint) = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("sha256="))
    {
        let compact = compact_hex_fingerprint(fingerprint)?;
        if compact.len() == 64 {
            return Some((Some("sha256"), compact));
        }
        return None;
    }
    if let Some(fingerprint) = value
        .strip_prefix("openpgp:")
        .or_else(|| value.strip_prefix("pgp:"))
    {
        let compact = compact_hex_fingerprint(fingerprint)?;
        if compact.len() >= 16 {
            return Some((Some("openpgp"), compact));
        }
        return None;
    }
    let compact = compact_hex_fingerprint(&value)?;
    if compact.len() >= 16 {
        return Some((None, compact));
    }
    None
}

fn compact_hex_fingerprint(value: &str) -> Option<String> {
    let mut compact = String::new();
    for ch in value.chars() {
        if ch.is_ascii_hexdigit() {
            compact.push(ch.to_ascii_lowercase());
        } else if !matches!(ch, ' ' | ':' | '-' | '_') {
            return None;
        }
    }
    (!compact.is_empty()).then_some(compact)
}

fn apply_policy_status(
    status: &mut MessageCryptoStatus,
    verification: Option<&CryptoVerificationOptions>,
) {
    let Some(verification) = verification else {
        status.policy_status = CryptoPolicyStatus::NotConfigured;
        return;
    };
    if !verification.requires_crypto_policy() {
        status.policy_status = CryptoPolicyStatus::NotConfigured;
        return;
    }
    let mut failures = Vec::new();
    if verification.require_signed && !status.signed {
        failures.push("crypto policy requires a signed message".to_string());
    }
    if verification.require_valid_signature
        && status.signature_status != CryptoSignatureStatus::Valid
    {
        failures.push(format!(
            "crypto policy requires a valid signature, got {:?}",
            status.signature_status
        ));
    }
    if verification.require_trusted_signer && status.trust_status != CryptoTrustStatus::Trusted {
        failures.push(format!(
            "crypto policy requires a trusted signer, got {:?}",
            status.trust_status
        ));
    }
    if status.trust_status == CryptoTrustStatus::Rejected {
        failures.push("crypto policy rejected signer".to_string());
    }
    if failures.is_empty() {
        status.policy_status = CryptoPolicyStatus::Satisfied;
    } else {
        status.policy_status = CryptoPolicyStatus::Failed;
        status.errors.extend(failures);
    }
}

#[cfg(test)]
pub(crate) fn classify_crypto_status_for_test(
    mut status: MessageCryptoStatus,
    verification: Option<&CryptoVerificationOptions>,
) -> MessageCryptoStatus {
    apply_trust_status(&mut status, verification);
    apply_policy_status(&mut status, verification);
    status
}

pub(crate) fn detect_message_crypto(message: &ParsedMessage<'_>) -> MessageCryptoStatus {
    let mut status = MessageCryptoStatus::default();
    for part in &message.parts {
        let content_type = part
            .content_type()
            .map(|value| value.c_type.as_ref().to_ascii_lowercase())
            .unwrap_or_default();
        let protocol = part
            .content_type()
            .and_then(|value| value.attribute("protocol"))
            .map(str::to_ascii_lowercase);
        let smime_type = part
            .content_type()
            .and_then(|value| value.attribute("smime-type"))
            .map(str::to_ascii_lowercase);

        if content_type == "multipart/signed" {
            status.signed = true;
            if protocol.as_deref() == Some("application/pgp-signature") {
                status.protocol = Some(CryptoProtocol::Openpgp);
            } else if protocol.as_deref() == Some("application/pkcs7-signature")
                || protocol.as_deref() == Some("application/x-pkcs7-signature")
            {
                status.protocol = Some(CryptoProtocol::Smime);
            }
        }
        if content_type == "multipart/encrypted"
            && protocol.as_deref() == Some("application/pgp-encrypted")
        {
            status.protocol = Some(CryptoProtocol::Openpgp);
            status.encrypted = true;
        }
        if matches!(
            content_type.as_str(),
            "application/pkcs7-mime" | "application/x-pkcs7-mime"
        ) {
            status.protocol = Some(CryptoProtocol::Smime);
            match smime_type.as_deref() {
                Some("signed-data") => status.signed = true,
                Some("enveloped-data" | "authenveloped-data") => status.encrypted = true,
                _ => {}
            }
        }
        if content_type == "application/pgp-signature" {
            status.protocol = Some(CryptoProtocol::Openpgp);
            status.signed = true;
        }
    }
    if status.signed {
        status.signature_status = CryptoSignatureStatus::UnknownKey;
    }
    status
}

fn detect_raw_message_crypto(raw: &[u8]) -> MessageCryptoStatus {
    let header_end = raw_header_end(raw);
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let mut status = MessageCryptoStatus::default();
    detect_crypto_headers(&mut status, &headers, header_contains_anywhere);

    #[cfg(feature = "crypto-openpgp")]
    if crypto_undetected(&status) && openpgp::contains_signed_message(raw) {
        mark_signed(&mut status, CryptoProtocol::Openpgp);
    }

    #[cfg(feature = "crypto-smime")]
    if crypto_undetected(&status) && smime::contains_signed_data(raw) {
        mark_signed(&mut status, CryptoProtocol::Smime);
    }

    #[cfg(feature = "crypto-openpgp")]
    if crypto_undetected(&status) && openpgp::contains_encrypted_message(raw) {
        mark_encrypted(&mut status, CryptoProtocol::Openpgp);
    }

    #[cfg(feature = "crypto-smime")]
    if crypto_undetected(&status) && smime::contains_enveloped_data(raw) {
        mark_encrypted(&mut status, CryptoProtocol::Smime);
    }

    if crypto_undetected(&status) {
        let raw_headers = String::from_utf8_lossy(raw).to_ascii_lowercase();
        detect_crypto_headers(&mut status, &raw_headers, raw_contains_mime_header);
    }

    status
}

fn raw_header_end(raw: &[u8]) -> usize {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|window| window == b"\n\n"))
        .unwrap_or(raw.len())
}

fn detect_crypto_headers(
    status: &mut MessageCryptoStatus,
    headers: &str,
    header_matches: fn(&str, &str) -> bool,
) {
    if header_matches(headers, "content-type: multipart/signed") {
        detect_multipart_signed_headers(status, headers);
    } else if header_matches(headers, "content-type: multipart/encrypted")
        && contains_any(
            headers,
            &[
                "protocol=\"application/pgp-encrypted\"",
                "protocol=application/pgp-encrypted",
            ],
        )
    {
        mark_encrypted(status, CryptoProtocol::Openpgp);
    } else if header_matches(headers, "content-type: application/pkcs7-mime")
        || header_matches(headers, "content-type: application/x-pkcs7-mime")
    {
        detect_smime_application_headers(status, headers);
    }
}

fn detect_multipart_signed_headers(status: &mut MessageCryptoStatus, headers: &str) {
    if contains_any(
        headers,
        &[
            "protocol=\"application/pgp-signature\"",
            "protocol=application/pgp-signature",
        ],
    ) {
        mark_signed(status, CryptoProtocol::Openpgp);
    } else if contains_any(
        headers,
        &[
            "protocol=\"application/pkcs7-signature\"",
            "protocol=application/pkcs7-signature",
            "protocol=\"application/x-pkcs7-signature\"",
            "protocol=application/x-pkcs7-signature",
        ],
    ) {
        mark_signed(status, CryptoProtocol::Smime);
    }
}

fn detect_smime_application_headers(status: &mut MessageCryptoStatus, headers: &str) {
    status.protocol = Some(CryptoProtocol::Smime);
    if contains_any(
        headers,
        &["smime-type=signed-data", "smime-type=\"signed-data\""],
    ) {
        status.signed = true;
        status.signature_status = CryptoSignatureStatus::UnknownKey;
    }
    if contains_any(
        headers,
        &[
            "smime-type=enveloped-data",
            "smime-type=\"enveloped-data\"",
            "smime-type=authenveloped-data",
            "smime-type=\"authenveloped-data\"",
        ],
    ) {
        status.encrypted = true;
    }
}

fn mark_signed(status: &mut MessageCryptoStatus, protocol: CryptoProtocol) {
    status.protocol = Some(protocol);
    status.signed = true;
    status.signature_status = CryptoSignatureStatus::UnknownKey;
}

fn mark_encrypted(status: &mut MessageCryptoStatus, protocol: CryptoProtocol) {
    status.protocol = Some(protocol);
    status.encrypted = true;
}

fn crypto_undetected(status: &MessageCryptoStatus) -> bool {
    status.protocol.is_none() && !status.signed && !status.encrypted
}

fn header_contains_anywhere(headers: &str, header_prefix: &str) -> bool {
    headers.contains(header_prefix)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn raw_contains_mime_header(raw: &str, header_prefix: &str) -> bool {
    raw.starts_with(header_prefix) || raw.contains(&format!("\n{header_prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CryptoTrustStatus;

    fn valid_signed_status() -> MessageCryptoStatus {
        MessageCryptoStatus {
            protocol: Some(CryptoProtocol::Openpgp),
            signed: true,
            encrypted: false,
            signature_status: CryptoSignatureStatus::Valid,
            trust_status: CryptoTrustStatus::Unverified,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: vec!["ABCDEF1234567890".to_string()],
            errors: Vec::new(),
        }
    }

    #[test]
    fn trust_status_is_trusted_for_expected_valid_signer() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["abcdef1234567890".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
    }

    #[test]
    fn trust_status_normalizes_grouped_openpgp_fingerprints() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["ABCD EF12 3456 7890".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
    }

    #[test]
    fn trust_status_normalizes_grouped_smime_sha256_fingerprints() {
        let mut status = MessageCryptoStatus {
            protocol: Some(CryptoProtocol::Smime),
            signed: true,
            encrypted: false,
            signature_status: CryptoSignatureStatus::Valid,
            trust_status: CryptoTrustStatus::Unverified,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: vec![
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
            ],
            errors: Vec::new(),
        };
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec![
                "SHA256:0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567 89AB CDEF"
                    .to_string(),
            ],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
    }

    #[test]
    fn trust_status_matches_openpgp_prefixed_trusted_id_against_bare_fingerprint() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["openpgp:ABCD EF12 3456 7890".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
    }

    #[test]
    fn trust_status_matches_bare_hex_trusted_id_against_sha256_prefixed_signer() {
        let mut status = valid_signed_status();
        status.signer_ids = vec![
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ];
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec![
                "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string(),
            ],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
    }

    #[test]
    fn trust_status_keeps_distinct_namespaces_apart() {
        let mut status = valid_signed_status();
        status.signer_ids = vec![
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ];
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec![
                "openpgp:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
            ],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Untrusted);
    }

    #[test]
    fn trust_status_is_untrusted_when_valid_signer_is_not_expected() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["someone-else".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Untrusted);
    }

    #[test]
    fn trust_status_keeps_subject_matching_exact() {
        let mut status = MessageCryptoStatus {
            protocol: Some(CryptoProtocol::Smime),
            signed: true,
            encrypted: false,
            signature_status: CryptoSignatureStatus::Valid,
            trust_status: CryptoTrustStatus::Unverified,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: vec!["CN=Alice Example".to_string()],
            errors: Vec::new(),
        };
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["Alice Example".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Untrusted);
    }

    #[test]
    fn trust_status_is_unknown_for_valid_signer_without_policy() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Unknown);
    }

    #[test]
    fn trust_status_is_rejected_for_rejected_valid_signer() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: vec!["ABCD EF12 3456 7890".to_string()],
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Rejected);
    }

    #[test]
    fn rejected_signer_takes_precedence_over_trusted_signer() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["ABCDEF1234567890".to_string()],
            rejected_signer_ids: vec!["ABCD EF12 3456 7890".to_string()],
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Rejected);
    }

    #[test]
    fn trust_status_is_unverified_for_invalid_signature() {
        let mut status = valid_signed_status();
        status.signature_status = CryptoSignatureStatus::Invalid;
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["ABCDEF1234567890".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Unverified);
    }

    #[test]
    fn policy_status_fails_when_signature_required_but_missing() {
        let mut status = MessageCryptoStatus::default();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: true,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_policy_status(&mut status, Some(&verification));

        assert_eq!(status.policy_status, CryptoPolicyStatus::Failed);
        assert!(
            status
                .errors
                .iter()
                .any(|error| error.contains("signed message"))
        );
    }

    #[test]
    fn policy_status_fails_when_valid_signature_required_but_invalid() {
        let mut status = valid_signed_status();
        status.signature_status = CryptoSignatureStatus::Invalid;
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: true,
            require_trusted_signer: false,
        };

        apply_policy_status(&mut status, Some(&verification));

        assert_eq!(status.policy_status, CryptoPolicyStatus::Failed);
        assert!(
            status
                .errors
                .iter()
                .any(|error| error.contains("valid signature"))
        );
    }

    #[test]
    fn policy_status_satisfied_when_trusted_signer_required_and_matched() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["ABCD EF12 3456 7890".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: true,
            require_valid_signature: true,
            require_trusted_signer: true,
        };

        apply_trust_status(&mut status, Some(&verification));
        apply_policy_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Trusted);
        assert_eq!(status.policy_status, CryptoPolicyStatus::Satisfied);
    }

    #[test]
    fn policy_status_fails_when_trusted_signer_required_but_unmatched() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["not-the-signer".to_string()],
            rejected_signer_ids: Vec::new(),
            require_signed: true,
            require_valid_signature: true,
            require_trusted_signer: true,
        };

        apply_trust_status(&mut status, Some(&verification));
        apply_policy_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Untrusted);
        assert_eq!(status.policy_status, CryptoPolicyStatus::Failed);
    }

    #[test]
    fn policy_status_fails_when_signer_is_rejected() {
        let mut status = valid_signed_status();
        let verification = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: vec!["ABCD EF12 3456 7890".to_string()],
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        };

        apply_trust_status(&mut status, Some(&verification));
        apply_policy_status(&mut status, Some(&verification));

        assert_eq!(status.trust_status, CryptoTrustStatus::Rejected);
        assert_eq!(status.policy_status, CryptoPolicyStatus::Failed);
        assert!(status.errors.iter().any(|error| error.contains("rejected")));
    }
}
