//! Records support for persisted cryptographic trust.

use super::{
    CryptoKeyMaterial, CryptoProtocol, CryptoRevocationMode, CryptoTrustDecision,
    CryptoTrustDiscoveryMode, CryptoTrustPolicy, CryptoTrustRecord, CryptoTrustScope,
    CryptoTrustSource, HashSet, MailJniError, RuntimeConfig, Sha1, Sha1Digest, StoreSnapshot,
};

pub(super) fn upsert_crypto_trust_record_in_snapshot(
    snapshot: &mut StoreSnapshot,
    record: CryptoTrustRecord,
) {
    if let Some(existing) = snapshot
        .crypto_trust_records
        .iter_mut()
        .find(|existing| existing.account_id == record.account_id && existing.id == record.id)
    {
        *existing = record;
    } else {
        snapshot.crypto_trust_records.push(record);
    }
}

pub(super) fn validate_crypto_trust_record(record: &CryptoTrustRecord) -> Result<(), MailJniError> {
    if record.id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "crypto trust record id must not be empty".to_string(),
        ));
    }
    if record.account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    if record.scope != CryptoTrustScope::Account && record.scope_value.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "scopeValue must not be empty for contact and domain trust records".to_string(),
        ));
    }
    if record.signer_ids.is_empty()
        && record.issuer_serial_ids.is_empty()
        && record.material.is_none()
    {
        return Err(MailJniError::InvalidRequest(
            "crypto trust record requires material or signer identifiers".to_string(),
        ));
    }
    if let Some(material) = &record.material {
        validate_public_crypto_material(material)?;
    }
    Ok(())
}

pub(super) fn validate_public_crypto_material(
    material: &CryptoKeyMaterial,
) -> Result<(), MailJniError> {
    if material.passphrase.is_some() {
        return Err(MailJniError::InvalidRequest(
            "crypto trust material must not contain a passphrase".to_string(),
        ));
    }
    let upper = material.value.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY")
        || upper.contains("PGP PRIVATE")
        || upper.contains("PGP SECRET")
        || upper.contains("BEGIN ENCRYPTED PRIVATE KEY")
    {
        return Err(MailJniError::InvalidRequest(
            "crypto trust material must be public verification material".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn normalize_crypto_trust_record(record: &mut CryptoTrustRecord) {
    record.account_id = normalize_identity(&record.account_id);
    record.scope_value = match record.scope {
        CryptoTrustScope::Account => record.account_id.clone(),
        CryptoTrustScope::Contact => normalize_identity(&record.scope_value),
        CryptoTrustScope::Domain => normalize_domain(&record.scope_value),
    };
    normalize_string_vec(&mut record.signer_ids);
    normalize_string_vec(&mut record.issuer_serial_ids);
    record.confidence = record.confidence.map(|confidence| confidence.min(100));
}

pub(super) fn normalize_crypto_trust_policy(
    policy: &mut CryptoTrustPolicy,
) -> Result<(), MailJniError> {
    policy.account_id = normalize_identity(&policy.account_id);
    if policy.account_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    policy.network_timeout_ms = policy.network_timeout_ms.clamp(250, 30_000);
    policy.cache_ttl_ms = policy.cache_ttl_ms.clamp(60_000, 604_800_000);
    Ok(())
}

pub(crate) fn default_crypto_trust_policy(account_id: String) -> CryptoTrustPolicy {
    CryptoTrustPolicy {
        account_id,
        tofu: CryptoTrustDiscoveryMode::PendingOnly,
        autocrypt: CryptoTrustDiscoveryMode::PendingOnly,
        wkd: CryptoTrustDiscoveryMode::Disabled,
        os_ca_import: CryptoTrustDiscoveryMode::Disabled,
        revocation: CryptoRevocationMode::SoftFail,
        network_timeout_ms: 3000,
        cache_ttl_ms: 86_400_000,
        created_at_ms: 0,
        updated_at_ms: 0,
    }
}

pub(super) fn default_crypto_trust_policy_with_config(
    account_id: String,
    config: &RuntimeConfig,
) -> CryptoTrustPolicy {
    let mut policy = default_crypto_trust_policy(account_id);
    if let Some(value) = config.crypto_defaults.tofu {
        policy.tofu = value;
    }
    if let Some(value) = config.crypto_defaults.autocrypt {
        policy.autocrypt = value;
    }
    if let Some(value) = config.crypto_defaults.wkd {
        policy.wkd = value;
    }
    if let Some(value) = config.crypto_defaults.os_ca_import {
        policy.os_ca_import = value;
    }
    if let Some(value) = config.crypto_defaults.revocation {
        policy.revocation = value;
    }
    if let Some(value) = config.crypto_defaults.network_timeout_ms {
        policy.network_timeout_ms = value.clamp(250, 30_000);
    }
    if let Some(value) = config.crypto_defaults.cache_ttl_ms {
        policy.cache_ttl_ms = value.clamp(60_000, 604_800_000);
    }
    policy
}

pub(super) fn normalize_string_vec(values: &mut Vec<String>) {
    for value in values.iter_mut() {
        *value = value.trim().to_string();
    }
    values.retain(|value| !value.is_empty());
    values.sort_by_key(|value| value.to_ascii_lowercase());
    values.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
}

pub(super) fn crypto_trust_record_matches_scope(
    record: &CryptoTrustRecord,
    contacts: &HashSet<String>,
    domains: &HashSet<String>,
) -> bool {
    match record.scope {
        CryptoTrustScope::Account => true,
        CryptoTrustScope::Contact => contacts.contains(&record.scope_value),
        CryptoTrustScope::Domain => domains.contains(&record.scope_value),
    }
}

pub(super) fn crypto_trust_record_matches_protocol(
    record: &CryptoTrustRecord,
    protocol: Option<CryptoProtocol>,
) -> bool {
    match (protocol, record.protocol) {
        (Some(protocol), Some(record_protocol)) => protocol == record_protocol,
        (_, None) => true,
        (None, Some(_)) => false,
    }
}

pub(super) fn active_crypto_trust_record(record: &CryptoTrustRecord, now_ms: u64) -> bool {
    match record.decision {
        CryptoTrustDecision::Pending
        | CryptoTrustDecision::Rejected
        | CryptoTrustDecision::Revoked => true,
        CryptoTrustDecision::Trusted => {
            record.valid_from_ms.is_none_or(|from| now_ms >= from)
                && record.valid_until_ms.is_none_or(|until| now_ms <= until)
        }
    }
}

pub(super) fn normalize_scope_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.contains('@') {
        normalize_identity(trimmed)
    } else {
        normalize_domain(trimmed)
    }
}

pub(super) fn normalize_identity(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

pub(super) fn normalize_domain(value: &str) -> String {
    value.trim().trim_start_matches('@').to_ascii_lowercase()
}

pub(super) fn push_unique_material(
    materials: &mut Vec<CryptoKeyMaterial>,
    material: CryptoKeyMaterial,
) {
    if !materials.iter().any(|existing| existing == &material) {
        materials.push(material);
    }
}

pub(super) fn push_unique_strings(
    target: &mut Vec<String>,
    values: impl IntoIterator<Item = String>,
) {
    for value in values {
        if !value.trim().is_empty()
            && !target
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&value))
        {
            target.push(value);
        }
    }
}

pub(super) fn snapshot_has_non_pending_signer(
    snapshot: &StoreSnapshot,
    account_id: &str,
    signer_ids: &[String],
) -> bool {
    !signer_ids.is_empty()
        && snapshot.crypto_trust_records.iter().any(|record| {
            record.account_id == account_id
                && record.decision != CryptoTrustDecision::Pending
                && signer_ids.iter().any(|signer| {
                    record
                        .signer_ids
                        .iter()
                        .chain(record.issuer_serial_ids.iter())
                        .any(|existing| existing.eq_ignore_ascii_case(signer))
                })
        })
}

pub(super) fn record_matches_any_signer(record: &CryptoTrustRecord, signer_ids: &[String]) -> bool {
    signer_ids.iter().any(|signer| {
        record
            .signer_ids
            .iter()
            .chain(record.issuer_serial_ids.iter())
            .any(|existing| existing.eq_ignore_ascii_case(signer))
    })
}

pub(super) fn source_record_prefix(source: CryptoTrustSource) -> &'static str {
    match source {
        CryptoTrustSource::Manual => "manual",
        CryptoTrustSource::Tofu => "tofu",
        CryptoTrustSource::Autocrypt => "autocrypt",
        CryptoTrustSource::Wkd => "wkd",
        CryptoTrustSource::OsCa => "os-ca",
        CryptoTrustSource::EnterpriseCa => "enterprise-ca",
        CryptoTrustSource::Ocsp => "ocsp",
        CryptoTrustSource::Crl => "crl",
    }
}

pub(super) fn protocol_record_part(protocol: CryptoProtocol) -> &'static str {
    match protocol {
        CryptoProtocol::Smime => "smime",
        CryptoProtocol::Openpgp => "openpgp",
    }
}

pub(super) fn stable_hash_hex(bytes: &[u8]) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub(crate) fn unfolded_header_values(raw: &[u8], wanted_name: &str) -> Vec<String> {
    let headers = split_raw_headers(raw);
    let mut values = Vec::new();
    let mut current_name = String::new();
    let mut current_value = String::new();
    for line in headers.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !current_value.is_empty() {
                current_value.push(' ');
            }
            current_value.push_str(line.trim());
            continue;
        }
        if !current_name.is_empty() && current_name.eq_ignore_ascii_case(wanted_name) {
            push_trimmed_string(&mut values, &current_value);
        }
        let Some((name, value)) = line.split_once(':') else {
            current_name.clear();
            current_value.clear();
            continue;
        };
        current_name.clear();
        current_name.push_str(name.trim());
        current_value.clear();
        current_value.push_str(value.trim());
    }
    if !current_name.is_empty() && current_name.eq_ignore_ascii_case(wanted_name) {
        push_trimmed_string(&mut values, &current_value);
    }
    values
}

pub(super) fn split_raw_headers(raw: &[u8]) -> String {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|window| window == b"\n\n"))
        .unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub(crate) fn parse_semicolon_params(value: &str) -> std::collections::HashMap<String, String> {
    let mut params = std::collections::HashMap::new();
    for part in split_semicolon_quoted(value) {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        params.insert(
            name.trim().to_ascii_lowercase(),
            unquote_header_value(value.trim()),
        );
    }
    params
}

pub(super) fn split_semicolon_quoted(value: &str) -> Vec<String> {
    let mut parts = Vec::with_capacity(value.matches(';').count().saturating_add(1));
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => {
                escaped = true;
            }
            '"' => {
                quoted = !quoted;
                current.push(ch);
            }
            ';' if !quoted => {
                push_trimmed_string(&mut parts, &current);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        push_trimmed_string(&mut parts, &current);
    }
    parts
}

pub(super) fn push_trimmed_string(values: &mut Vec<String>, value: &str) {
    values.push(value.trim().to_string());
}

pub(super) fn unquote_header_value(value: &str) -> String {
    let value = value.trim();
    let Some(stripped) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return value.to_string();
    };
    let mut output = String::new();
    let mut escaped = false;
    for ch in stripped.chars() {
        if escaped {
            output.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            output.push(ch);
        }
    }
    output
}

pub(crate) fn compact_header_base64(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_whitespace()).collect()
}

pub(crate) fn wkd_local_part_hash(local: &str) -> String {
    zbase32(&Sha1::digest(local.to_ascii_lowercase().as_bytes()))
}

pub(super) fn zbase32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut output = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            let index = ((buffer >> (bits - 5)) & 0x1f) as usize;
            output.push(ALPHABET[index] as char);
            bits -= 5;
            buffer &= (1u32 << bits) - 1;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        output.push(ALPHABET[index] as char);
    }
    output
}
