//! CMS signature parsing, certificate matching, and signature verification.

use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName, name::GeneralName,
};

use super::{
    Certificate, CertificateChoices, ContentInfo, CryptoPolicyStatus, CryptoProtocol,
    CryptoSignatureStatus, CryptoTrustStatus, CryptoVerificationOptions, Decode, DecodePublicKey,
    Digest, ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, Encode, ID_CONTENT_TYPE, ID_DATA,
    ID_MESSAGE_DIGEST, ID_SHA_256, ID_SHA_384, ID_SHA_512, ID_SIGNED_DATA, MessageCryptoStatus,
    ObjectIdentifier, OctetString, RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION,
    SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION, Sha256, Sha384, Sha512, SignedData,
    SignerIdentifier, SystemTime, Verifier, parse_certificate,
};

pub(super) fn verify_with_supplied_signer_certificate(
    signed_content: &[u8],
    signature_der: &[u8],
    supplied_certs: &[Certificate],
) -> Option<MessageCryptoStatus> {
    let content_info = match ContentInfo::from_der(signature_der) {
        Ok(content_info) => content_info,
        Err(error) => return Some(leaf_verification_status_unsupported(error.to_string())),
    };
    if content_info.content_type != ID_SIGNED_DATA {
        return Some(leaf_verification_status_unsupported(format!(
            "expected signed-data ContentInfo, got {}",
            content_info.content_type
        )));
    }
    let signed_data_der = match content_info.content.to_der() {
        Ok(value) => value,
        Err(error) => return Some(leaf_verification_status_unsupported(error.to_string())),
    };
    let signed_data = match SignedData::from_der(signed_data_der.as_slice()) {
        Ok(value) => value,
        Err(error) => return Some(leaf_verification_status_unsupported(error.to_string())),
    };
    if signed_data.encap_content_info.econtent_type != ID_DATA {
        return Some(leaf_verification_status_unsupported(format!(
            "expected id-data signed content, got {}",
            signed_data.encap_content_info.econtent_type
        )));
    }
    if signed_data.encap_content_info.econtent.is_some() {
        return Some(leaf_verification_status_unsupported(
            "detached signature unexpectedly includes eContent".to_string(),
        ));
    }

    let total_signers = signed_data.signer_infos.0.iter().count();
    let mut matched = 0_usize;
    let mut valid_matches = 0_usize;
    let mut valid_signers = Vec::new();
    let mut signer_ids = Vec::new();
    let mut errors = Vec::new();
    let mut unsupported = false;

    for signer_info in signed_data.signer_infos.0.iter() {
        let Some(supplied_cert) = supplied_certs.iter().find(|cert| {
            signer_identifier_matches_certificate(&signer_info.sid, cert).unwrap_or(false)
        }) else {
            continue;
        };
        matched += 1;
        let ids = certificate_identity_ids(supplied_cert);
        push_unique_all(&mut signer_ids, ids.iter().cloned());
        match verify_signer_with_supplied_certificate(signed_content, signer_info, supplied_cert) {
            Ok(()) => {
                valid_matches += 1;
                push_unique_all(&mut valid_signers, ids);
            }
            Err(error) => {
                if is_unsupported_verification_error(&error) {
                    unsupported = true;
                }
                errors.push(error);
            }
        }
    }

    if matched == 0 || matched < total_signers {
        return None;
    }

    Some(MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed: true,
        encrypted: false,
        signature_status: if valid_matches == matched {
            CryptoSignatureStatus::Valid
        } else if unsupported {
            CryptoSignatureStatus::Unsupported
        } else {
            CryptoSignatureStatus::Invalid
        },
        trust_status: CryptoTrustStatus::Unverified,
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: if valid_signers.is_empty() {
            signer_ids
        } else {
            valid_signers
        },
        errors,
    })
}

pub(super) fn leaf_verification_status_unsupported(error: String) -> MessageCryptoStatus {
    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed: true,
        encrypted: false,
        signature_status: CryptoSignatureStatus::Unsupported,
        trust_status: CryptoTrustStatus::Unverified,
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: Vec::new(),
        errors: vec![error],
    }
}

pub(super) fn smime_signer_ids(signature_der: &[u8], fallback: Vec<String>) -> Vec<String> {
    let mut ids = fallback;
    push_unique_all(&mut ids, cms_signer_certificate_ids(signature_der));
    ids
}

pub(super) fn cms_signer_certificate_ids(signature_der: &[u8]) -> Vec<String> {
    let mut ids = Vec::new();
    for cert in signer_certificates(signature_der, &[]) {
        push_unique_all(&mut ids, certificate_identity_ids(&cert));
    }
    ids
}

/// Resolves each signer to one certificate, preferring those embedded in the
/// message. This is the order used for verification, so a second embedded
/// certificate that merely shares the identifier is never reported.
fn signer_certificates(signature_der: &[u8], supplied: &[Certificate]) -> Vec<Certificate> {
    let Ok(signed_data) = signed_data_from_content_info(signature_der) else {
        return Vec::new();
    };
    let embedded = signed_data
        .certificates
        .iter()
        .flat_map(|certificates| certificates.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert),
            CertificateChoices::Other(_) => None,
        });
    signed_data
        .signer_infos
        .0
        .iter()
        .filter_map(|signer_info| {
            embedded.clone().chain(supplied).find(|cert| {
                signer_identifier_matches_certificate(&signer_info.sid, cert).unwrap_or(false)
            })
        })
        .cloned()
        .collect()
}

/// Whether a supplied certificate may issue other certificates.
pub(super) fn is_trust_anchor(cert: &Certificate) -> bool {
    let tbs = cert.tbs_certificate();
    if tbs.version() == x509_cert::Version::V1 {
        // Version 1 roots predate basicConstraints.
        return tbs.subject() == tbs.issuer();
    }
    let is_ca = matches!(
        tbs.get_extension::<BasicConstraints>(),
        Ok(Some((_, constraints))) if constraints.ca
    );
    let may_sign_certificates = match tbs.get_extension::<KeyUsage>() {
        Ok(usage) => usage.is_none_or(|(_, usage)| usage.key_cert_sign()),
        Err(_) => false,
    };
    is_ca && may_sign_certificates
}

pub(super) fn check_signer_certificate_usage(
    signature_der: &[u8],
    supplied: &[Certificate],
) -> Result<(), String> {
    signer_certificates(signature_der, supplied)
        .iter()
        .try_for_each(validate_certificate_usage)
}

/// Enforces RFC 8550 sections 4.4.2 and 4.4.4 on a signer certificate.
fn validate_certificate_usage(cert: &Certificate) -> Result<(), String> {
    const EMAIL_PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");
    const ANY_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");

    let tbs = cert.tbs_certificate();
    let key_usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|error| format!("S/MIME signer certificate key usage is malformed: {error}"))?;
    if key_usage.is_some_and(|(_, usage)| !usage.digital_signature() && !usage.non_repudiation()) {
        return Err("S/MIME signer certificate key usage does not permit signatures".to_string());
    }
    let extended_key_usage = tbs.get_extension::<ExtendedKeyUsage>().map_err(|error| {
        format!("S/MIME signer certificate extended key usage is malformed: {error}")
    })?;
    if extended_key_usage.is_some_and(|(_, usage)| {
        !usage.0.contains(&EMAIL_PROTECTION) && !usage.0.contains(&ANY_EXTENDED_KEY_USAGE)
    }) {
        return Err(
            "S/MIME signer certificate extended key usage does not permit email protection"
                .to_string(),
        );
    }
    Ok(())
}

/// Checks the sender against the signer certificates (RFC 8550 section 3).
///
/// Certificates without email addresses carry no claim to compare. A match on
/// `Sender` alone is accepted as delegated sending, but noted in `errors`
/// because readers usually see only `From`.
pub(super) fn check_certificate_sender(
    signature_der: &[u8],
    verification: &CryptoVerificationOptions,
    message: &mail_parser::Message<'_>,
    errors: &mut Vec<String>,
) -> bool {
    let supplied: Vec<Certificate> = verification
        .materials
        .iter()
        .filter_map(|material| parse_certificate(material).ok())
        .collect();
    let emails: Vec<String> = signer_certificates(signature_der, &supplied)
        .iter()
        .flat_map(certificate_emails)
        .collect();
    // `body.from` shows the first address, so that is the one to compare.
    let from = first_address(message.from());
    let sender = first_address(message.sender());
    if emails.is_empty() || (from.is_none() && sender.is_none()) {
        return true;
    }
    let is_certified = |address: Option<&str>| {
        address.is_some_and(|address| {
            emails
                .iter()
                .any(|email| email.trim().eq_ignore_ascii_case(address.trim()))
        })
    };
    if is_certified(from) {
        return true;
    }
    if is_certified(sender) {
        errors.push(
            "signer certificate matches the Sender address, not the From address".to_string(),
        );
        return true;
    }
    false
}

fn first_address<'m>(addresses: Option<&'m mail_parser::Address<'_>>) -> Option<&'m str> {
    addresses?.first()?.address.as_deref()
}

fn certificate_emails(cert: &Certificate) -> Vec<String> {
    let tbs = cert.tbs_certificate();
    let mut emails = Vec::new();
    if let Ok(Some((_, names))) = tbs.get_extension::<SubjectAltName>() {
        emails.extend(names.0.iter().filter_map(|name| match name {
            GeneralName::Rfc822Name(email) => Some(email.to_string()),
            _ => None,
        }));
    }
    if let Ok(Some(email)) = tbs.subject().email_address() {
        emails.push(email.to_string());
    }
    emails
}

pub(super) fn signed_data_from_content_info(signature_der: &[u8]) -> Result<SignedData, String> {
    let content_info = ContentInfo::from_der(signature_der).map_err(|error| error.to_string())?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(format!(
            "expected signed-data ContentInfo, got {}",
            content_info.content_type
        ));
    }
    let signed_data_der = content_info
        .content
        .to_der()
        .map_err(|error| error.to_string())?;
    SignedData::from_der(signed_data_der.as_slice()).map_err(|error| error.to_string())
}

pub(super) fn certificate_identity_ids(cert: &Certificate) -> Vec<String> {
    let mut ids = vec![cert.tbs_certificate().subject().to_string()];
    if let Ok(der) = cert.to_der() {
        ids.push(format!("sha256:{}", hex_lower(&Sha256::digest(&der))));
    }
    if let Some(issuer_serial) = certificate_issuer_serial_id(cert) {
        ids.push(issuer_serial);
    }
    ids
}

pub(super) fn certificate_issuer_serial_id(cert: &Certificate) -> Option<String> {
    let issuer_der = cert.tbs_certificate().issuer().to_der().ok()?;
    let issuer_hash = hex_lower(&Sha256::digest(&issuer_der));
    let serial = hex_lower(cert.tbs_certificate().serial_number().as_bytes());
    Some(format!("issuerSerial:{issuer_hash}:{serial}"))
}

pub(super) fn push_unique_all(ids: &mut Vec<String>, values: impl IntoIterator<Item = String>) {
    for value in values {
        if !ids
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&value))
        {
            ids.push(value);
        }
    }
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn verify_signer_with_supplied_certificate(
    signed_content: &[u8],
    signer_info: &cms::signed_data::SignerInfo,
    signer_cert: &Certificate,
) -> Result<(), String> {
    validate_certificate_validity(signer_cert, SystemTime::now())?;
    validate_certificate_usage(signer_cert)?;
    let content_digest = verify_digest_content(signed_content, &signer_info.digest_alg.oid)?;
    let signed_attrs = signer_info
        .signed_attrs
        .as_ref()
        .ok_or_else(|| "S/MIME signed attributes are required".to_string())?;
    verify_message_digest_attribute(signed_attrs, &content_digest)?;
    let attrs_der = signed_attrs
        .to_der()
        .map_err(|error| format!("signed attributes DER encode failed: {error}"))?;
    verify_signature_with_certificate(
        signer_cert,
        &signer_info.signature_algorithm.oid,
        &signer_info.digest_alg.oid,
        &attrs_der,
        signer_info.signature.as_bytes(),
    )
}

pub(super) fn validate_certificate_validity(
    cert: &Certificate,
    now: SystemTime,
) -> Result<(), String> {
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_system_time();
    let not_after = validity.not_after.to_system_time();
    if now < not_before {
        return Err("S/MIME signer certificate is not yet valid".to_string());
    }
    if now > not_after {
        return Err("S/MIME signer certificate is expired".to_string());
    }
    Ok(())
}

pub(super) fn signer_identifier_matches_certificate(
    signer_id: &SignerIdentifier,
    cert: &Certificate,
) -> Result<bool, der::Error> {
    match signer_id {
        SignerIdentifier::IssuerAndSerialNumber(issuer_and_serial) => {
            let signer_issuer = issuer_and_serial.issuer.to_der()?;
            let cert_issuer = cert.tbs_certificate().issuer().to_der()?;
            Ok(signer_issuer == cert_issuer
                && cert.tbs_certificate().serial_number() == &issuer_and_serial.serial_number)
        }
        SignerIdentifier::SubjectKeyIdentifier(identifier) => Ok(cert
            .tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .is_some_and(|(_critical, subject_key_id)| {
                subject_key_id.0.as_bytes() == identifier.0.as_bytes()
            })),
    }
}

pub(super) fn verify_digest_content(
    content: &[u8],
    oid: &ObjectIdentifier,
) -> Result<Vec<u8>, String> {
    match *oid {
        value if value == ID_SHA_256 => Ok(Sha256::digest(content).to_vec()),
        value if value == ID_SHA_384 => Ok(Sha384::digest(content).to_vec()),
        value if value == ID_SHA_512 => Ok(Sha512::digest(content).to_vec()),
        _ => Err(format!("unsupported S/MIME digest algorithm OID {oid}")),
    }
}

pub(super) fn verify_message_digest_attribute(
    signed_attrs: &x509_cert::attr::Attributes,
    expected_digest: &[u8],
) -> Result<(), String> {
    let content_type = signed_attrs
        .iter()
        .find(|attribute| attribute.oid == ID_CONTENT_TYPE)
        .ok_or_else(|| "S/MIME content-type signed attribute is missing".to_string())?;
    let content_type_value = content_type
        .values
        .iter()
        .next()
        .ok_or_else(|| "S/MIME content-type signed attribute is empty".to_string())?
        .decode_as::<ObjectIdentifier>()
        .map_err(|_| {
            "S/MIME content-type signed attribute is not an object identifier".to_string()
        })?;
    if content_type_value != ID_DATA {
        return Err(format!(
            "S/MIME content-type signed attribute is {content_type_value}, expected {ID_DATA}"
        ));
    }

    let message_digest = signed_attrs
        .iter()
        .find(|attribute| attribute.oid == ID_MESSAGE_DIGEST)
        .ok_or_else(|| "S/MIME messageDigest signed attribute is missing".to_string())?;
    let digest_value = message_digest
        .values
        .iter()
        .next()
        .ok_or_else(|| "S/MIME messageDigest signed attribute is empty".to_string())?
        .decode_as::<OctetString>()
        .map_err(|_| "S/MIME messageDigest signed attribute is not an octet string".to_string())?;
    if digest_value.as_bytes() != expected_digest {
        return Err("S/MIME messageDigest does not match signed content".to_string());
    }

    Ok(())
}

pub(super) fn verify_signature_with_certificate(
    cert: &Certificate,
    signature_algorithm: &ObjectIdentifier,
    digest_algorithm: &ObjectIdentifier,
    signed_attrs_der: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    match *signature_algorithm {
        value if value == SHA_256_WITH_RSA_ENCRYPTION => {
            verify_rsa_signature::<Sha256>(cert, signed_attrs_der, signature_bytes)
        }
        value if value == SHA_384_WITH_RSA_ENCRYPTION => {
            verify_rsa_signature::<Sha384>(cert, signed_attrs_der, signature_bytes)
        }
        value if value == SHA_512_WITH_RSA_ENCRYPTION => {
            verify_rsa_signature::<Sha512>(cert, signed_attrs_der, signature_bytes)
        }
        value if value == RSA_ENCRYPTION => match *digest_algorithm {
            digest if digest == ID_SHA_256 => {
                verify_rsa_signature::<Sha256>(cert, signed_attrs_der, signature_bytes)
            }
            digest if digest == ID_SHA_384 => {
                verify_rsa_signature::<Sha384>(cert, signed_attrs_der, signature_bytes)
            }
            digest if digest == ID_SHA_512 => {
                verify_rsa_signature::<Sha512>(cert, signed_attrs_der, signature_bytes)
            }
            _ => Err(format!(
                "unsupported S/MIME rsaEncryption digest algorithm OID {digest_algorithm}"
            )),
        },
        value if value == ECDSA_WITH_SHA_256 => {
            verify_p256_signature(cert, signed_attrs_der, signature_bytes)
        }
        value if value == ECDSA_WITH_SHA_384 => {
            verify_p384_signature(cert, signed_attrs_der, signature_bytes)
        }
        _ => Err(format!(
            "unsupported S/MIME signature algorithm OID {signature_algorithm}"
        )),
    }
}

pub(super) fn verify_rsa_signature<D>(
    cert: &Certificate,
    signed_attrs_der: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String>
where
    D: Digest + const_oid::AssociatedOid,
{
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|error| format!("S/MIME certificate SPKI DER encode failed: {error}"))?;
    let public_key = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|error| format!("S/MIME RSA public key parse failed: {error}"))?;
    let verifying_key = rsa::pkcs1v15::VerifyingKey::<D>::new(public_key);
    let signature = rsa::pkcs1v15::Signature::try_from(signature_bytes)
        .map_err(|error| format!("S/MIME RSA signature parse failed: {error}"))?;
    verifying_key
        .verify(signed_attrs_der, &signature)
        .map_err(|error| format!("S/MIME RSA signature verification failed: {error}"))
}

pub(super) fn verify_p256_signature(
    cert: &Certificate,
    signed_attrs_der: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    let public_bytes = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_bytes)
        .map_err(|error| format!("S/MIME P-256 public key parse failed: {error}"))?;
    let signature = p256::ecdsa::DerSignature::try_from(signature_bytes)
        .map_err(|error| format!("S/MIME P-256 signature parse failed: {error}"))?;
    verifying_key
        .verify(signed_attrs_der, &signature)
        .map_err(|error| format!("S/MIME P-256 signature verification failed: {error}"))
}

pub(super) fn verify_p384_signature(
    cert: &Certificate,
    signed_attrs_der: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    let public_bytes = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    let verifying_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_bytes)
        .map_err(|error| format!("S/MIME P-384 public key parse failed: {error}"))?;
    let signature = p384::ecdsa::DerSignature::try_from(signature_bytes)
        .map_err(|error| format!("S/MIME P-384 signature parse failed: {error}"))?;
    verifying_key
        .verify(signed_attrs_der, &signature)
        .map_err(|error| format!("S/MIME P-384 signature verification failed: {error}"))
}

pub(super) fn is_unsupported_verification_error(error: &str) -> bool {
    error.contains("unsupported S/MIME")
}
