//! Discovery support for persisted cryptographic trust.

use super::records::{
    compact_header_base64, parse_semicolon_params, unfolded_header_values, wkd_local_part_hash,
};
use super::*;

pub(super) fn autocrypt_pending_records(
    account_id: &str,
    raw: &[u8],
    contacts: &[String],
) -> Vec<CryptoTrustRecord> {
    let mut records = Vec::new();
    for header in unfolded_header_values(raw, "autocrypt") {
        let params = parse_semicolon_params(&header);
        let Some(addr) = params.get("addr").map(|value| normalize_identity(value)) else {
            continue;
        };
        if !contacts.is_empty() && !contacts.iter().any(|contact| contact == &addr) {
            continue;
        }
        let Some(keydata) = params
            .get("keydata")
            .map(|value| compact_header_base64(value))
        else {
            continue;
        };
        let material = CryptoKeyMaterial {
            format: crate::models::CryptoKeyFormat::DerBase64,
            value: keydata,
            passphrase: None,
        };
        let Ok(signer_ids) = validate_openpgp_public_material(&material) else {
            continue;
        };
        let now = now_ms();
        records.push(CryptoTrustRecord {
            id: format!(
                "autocrypt-{addr}-{}",
                stable_hash_hex(material.value.as_bytes())
            ),
            account_id: account_id.to_string(),
            scope: CryptoTrustScope::Contact,
            scope_value: addr,
            protocol: Some(CryptoProtocol::Openpgp),
            kind: CryptoTrustRecordKind::Signer,
            material: Some(material),
            signer_ids,
            issuer_serial_ids: Vec::new(),
            decision: CryptoTrustDecision::Pending,
            source: CryptoTrustSource::Autocrypt,
            source_uri: None,
            source_header: Some(header),
            confidence: Some(70),
            revocation_status: CryptoRevocationStatus::NotChecked,
            revocation_checked_at_ms: None,
            revocation_next_check_at_ms: None,
            revocation_error: None,
            valid_from_ms: None,
            valid_until_ms: None,
            supersedes_record_id: None,
            superseded_by_record_id: None,
            created_at_ms: now,
            updated_at_ms: now,
        });
    }
    records
}

pub(super) fn tofu_pending_record(
    account_id: &str,
    contacts: &[String],
    domains: &[String],
    crypto: &MessageCryptoStatus,
) -> Option<CryptoTrustRecord> {
    if !crypto.signed
        || crypto.signature_status != crate::models::CryptoSignatureStatus::Valid
        || crypto.signer_ids.is_empty()
        // The signed part may have been lifted from someone else's message.
        || crypto
            .errors
            .iter()
            .any(|error| error == crate::crypto::PARTIAL_SIGNATURE_ERROR)
    {
        return None;
    }
    let contact = contacts.first().cloned();
    let (scope, scope_value) = if let Some(contact) = contact {
        (CryptoTrustScope::Contact, contact)
    } else {
        (CryptoTrustScope::Domain, domains.first()?.clone())
    };
    let protocol = crypto.protocol?;
    let now = now_ms();
    Some(CryptoTrustRecord {
        id: format!(
            "tofu-{}-{}-{}",
            protocol_record_part(protocol),
            scope_value,
            stable_hash_hex(crypto.signer_ids.join("|").as_bytes())
        ),
        account_id: account_id.to_string(),
        scope,
        scope_value,
        protocol: Some(protocol),
        kind: CryptoTrustRecordKind::Signer,
        material: None,
        signer_ids: crypto.signer_ids.clone(),
        issuer_serial_ids: Vec::new(),
        decision: CryptoTrustDecision::Pending,
        source: CryptoTrustSource::Tofu,
        source_uri: None,
        source_header: None,
        confidence: Some(50),
        revocation_status: CryptoRevocationStatus::NotChecked,
        revocation_checked_at_ms: None,
        revocation_next_check_at_ms: None,
        revocation_error: None,
        valid_from_ms: None,
        valid_until_ms: None,
        supersedes_record_id: None,
        superseded_by_record_id: None,
        created_at_ms: now,
        updated_at_ms: now,
    })
}

pub(super) async fn wkd_due_contacts(
    backend: &StoreBackend,
    account_id: &str,
    contacts: &[String],
    cache_ttl_ms: u64,
) -> Result<Vec<String>, MailJniError> {
    let account_id = account_id.to_string();
    let contacts = contacts.to_vec();
    with_locked_snapshot(backend, move |snapshot| {
        let now = now_ms();
        Ok(contacts
            .into_iter()
            .filter(|contact| {
                !snapshot.crypto_trust_records.iter().any(|record| {
                    record.account_id == account_id
                        && record.source == CryptoTrustSource::Wkd
                        && record.scope == CryptoTrustScope::Contact
                        && record.scope_value == *contact
                        && record.updated_at_ms.saturating_add(cache_ttl_ms).gt(&now)
                })
            })
            .collect())
    })
    .await
}

pub(super) async fn wkd_pending_record(
    account_id: &str,
    contact: &str,
    timeout_ms: u64,
) -> Result<CryptoTrustRecord, MailJniError> {
    let (local, domain) = contact.split_once('@').ok_or_else(|| {
        MailJniError::InvalidRequest("WKD discovery requires an email address".to_string())
    })?;
    validate_public_hostname(domain, "WKD domain")?;
    let hash = wkd_local_part_hash(local);
    let local_query = utf8_percent_encode(local, NON_ALPHANUMERIC).to_string();
    let urls = [
        format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local_query}"
        ),
        format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local_query}"),
    ];
    let config = current_runtime_config().await;
    let builder = reqwest::Client::builder().redirect(Policy::none());
    let client =
        reqwest_client_builder_with_config(builder, &config, Some(timeout_ms.clamp(250, 30_000)))?
            .build()
            .map_err(|error| MailJniError::Network(error.to_string()))?;
    let mut last_error = None;
    for url in urls {
        let Ok(parsed_url) = parse_public_https_url(&url, "WKD URL") else {
            continue;
        };
        match client.get(parsed_url).send().await {
            Ok(response) if response.status().is_success() => {
                let bytes =
                    limited_response_bytes(response, MAX_WKD_RESPONSE_BYTES, "WKD body").await?;
                let material = CryptoKeyMaterial {
                    format: crate::models::CryptoKeyFormat::DerBase64,
                    value: base64::engine::general_purpose::STANDARD.encode(bytes),
                    passphrase: None,
                };
                let signer_ids = validate_openpgp_public_material(&material)?;
                if !crate::crypto::openpgp_material_has_email(&material, contact)? {
                    return Err(MailJniError::Crypto(
                        "WKD key has no User ID for the requested address".to_string(),
                    ));
                }
                let now = now_ms();
                return Ok(CryptoTrustRecord {
                    id: format!(
                        "wkd-{contact}-{}",
                        stable_hash_hex(material.value.as_bytes())
                    ),
                    account_id: account_id.to_string(),
                    scope: CryptoTrustScope::Contact,
                    scope_value: contact.to_string(),
                    protocol: Some(CryptoProtocol::Openpgp),
                    kind: CryptoTrustRecordKind::Signer,
                    material: Some(material),
                    signer_ids,
                    issuer_serial_ids: Vec::new(),
                    decision: CryptoTrustDecision::Pending,
                    source: CryptoTrustSource::Wkd,
                    source_uri: Some(url),
                    source_header: None,
                    confidence: Some(80),
                    revocation_status: CryptoRevocationStatus::NotChecked,
                    revocation_checked_at_ms: None,
                    revocation_next_check_at_ms: None,
                    revocation_error: None,
                    valid_from_ms: None,
                    valid_until_ms: None,
                    supersedes_record_id: None,
                    superseded_by_record_id: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                });
            }
            Ok(response) => {
                last_error = Some(format!("WKD HTTP status {}", response.status()));
            }
            Err(error) => {
                last_error = Some(error.to_string());
            }
        }
    }
    Err(MailJniError::Network(
        last_error.unwrap_or_else(|| "WKD lookup failed".to_string()),
    ))
}

pub(super) fn wkd_failure_record(
    account_id: &str,
    contact: &str,
    error: &MailJniError,
) -> CryptoTrustRecord {
    let now = now_ms();
    CryptoTrustRecord {
        id: format!("wkd-failure-{contact}"),
        account_id: account_id.to_string(),
        scope: CryptoTrustScope::Contact,
        scope_value: contact.to_string(),
        protocol: Some(CryptoProtocol::Openpgp),
        kind: CryptoTrustRecordKind::Signer,
        material: None,
        signer_ids: vec![format!("wkd:{contact}")],
        issuer_serial_ids: Vec::new(),
        decision: CryptoTrustDecision::Pending,
        source: CryptoTrustSource::Wkd,
        source_uri: None,
        source_header: None,
        confidence: Some(0),
        revocation_status: CryptoRevocationStatus::NetworkError,
        revocation_checked_at_ms: Some(now),
        revocation_next_check_at_ms: None,
        revocation_error: Some(error.to_string()),
        valid_from_ms: None,
        valid_until_ms: None,
        supersedes_record_id: None,
        superseded_by_record_id: None,
        created_at_ms: now,
        updated_at_ms: now,
    }
}
