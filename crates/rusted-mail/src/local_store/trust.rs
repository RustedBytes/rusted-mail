//! Cryptographic trust records, policies, discovery, and revocation handling.

use super::*;

pub(crate) async fn upsert_crypto_trust_record(
    request_json: String,
) -> Result<Value, MailJniError> {
    let request: CryptoTrustRecordUpsertRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let mut record = request.record;
    validate_crypto_trust_record(&record)?;
    normalize_crypto_trust_record(&mut record);
    let now = now_ms();
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        let created_at_ms = snapshot
            .crypto_trust_records
            .iter()
            .find(|existing| existing.account_id == record.account_id && existing.id == record.id)
            .map_or(now, |existing| existing.created_at_ms);
        record.created_at_ms = if record.created_at_ms == 0 {
            created_at_ms
        } else {
            record.created_at_ms
        };
        record.updated_at_ms = now;
        if let Some(existing) = snapshot
            .crypto_trust_records
            .iter_mut()
            .find(|existing| existing.account_id == record.account_id && existing.id == record.id)
        {
            *existing = record;
        } else {
            snapshot.crypto_trust_records.push(record);
        }
        Ok(json!({}))
    })
    .await
}

pub(crate) async fn list_crypto_trust_records(
    request_json: String,
) -> Result<Vec<CryptoTrustRecord>, MailJniError> {
    let request: CryptoTrustRecordListRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let account_id = normalize_identity(&request.account_id);
    if account_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let scope_value = request.scope_value.as_deref().map(normalize_scope_value);
    let backend = active_store().await?;
    with_locked_snapshot(&backend, move |snapshot| {
        let now = now_ms();
        let trust_records = snapshot.crypto_trust_records.into_iter();
        let mut records: Vec<_> = trust_records
            .filter(|record| record.account_id == account_id)
            .filter(|record| request.scope.is_none_or(|scope| record.scope == scope))
            .filter(|record| {
                scope_value
                    .as_ref()
                    .is_none_or(|scope_value| record.scope_value == *scope_value)
            })
            .filter(|record| {
                request
                    .protocol
                    .is_none_or(|protocol| record.protocol == Some(protocol))
            })
            .filter(|record| request.include_expired || active_crypto_trust_record(record, now))
            .collect();
        records.sort_by(|left, right| {
            left.scope_value
                .cmp(&right.scope_value)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(records)
    })
    .await
}

pub(crate) async fn delete_crypto_trust_record(
    account_id: String,
    record_id: String,
) -> Result<Value, MailJniError> {
    let account_id = normalize_identity(&account_id);
    let record_id = record_id.trim().to_string();
    if account_id.is_empty() || record_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId and recordId must not be empty".to_string(),
        ));
    }
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        snapshot
            .crypto_trust_records
            .retain(|record| !(record.account_id == account_id && record.id == record_id));
        Ok(json!({}))
    })
    .await
}

pub(crate) async fn upsert_crypto_trust_policy(
    request_json: String,
) -> Result<Value, MailJniError> {
    let request: CryptoTrustPolicyUpsertRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let mut policy = request.policy;
    normalize_crypto_trust_policy(&mut policy)?;
    let now = now_ms();
    let backend = active_store().await?;
    update_locked_snapshot(&backend, move |snapshot| {
        let created_at_ms = snapshot
            .crypto_trust_policies
            .iter()
            .find(|existing| existing.account_id == policy.account_id)
            .map_or(now, |existing| existing.created_at_ms);
        policy.created_at_ms = if policy.created_at_ms == 0 {
            created_at_ms
        } else {
            policy.created_at_ms
        };
        policy.updated_at_ms = now;
        if let Some(existing) = snapshot
            .crypto_trust_policies
            .iter_mut()
            .find(|existing| existing.account_id == policy.account_id)
        {
            *existing = policy;
        } else {
            snapshot.crypto_trust_policies.push(policy);
        }
        Ok(json!({}))
    })
    .await
}

pub(crate) async fn get_crypto_trust_policy(
    account_id: String,
) -> Result<CryptoTrustPolicy, MailJniError> {
    let account_id = normalize_identity(&account_id);
    if account_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let backend = active_store().await?;
    let config = current_runtime_config().await;
    with_locked_snapshot(&backend, move |snapshot| {
        Ok(snapshot
            .crypto_trust_policies
            .into_iter()
            .find(|policy| policy.account_id == account_id)
            .unwrap_or_else(|| default_crypto_trust_policy_with_config(account_id, &config)))
    })
    .await
}

pub(crate) async fn import_crypto_trust_anchors(
    request_json: String,
) -> Result<Vec<CryptoTrustRecord>, MailJniError> {
    let request: CryptoTrustAnchorImportRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let account_id = normalize_identity(&request.account_id);
    if account_id.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    if request.materials.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "materials must not be empty".to_string(),
        ));
    }
    let scope = request.scope.unwrap_or(CryptoTrustScope::Account);
    let scope_value = request
        .scope_value
        .as_deref()
        .map_or_else(|| account_id.clone(), normalize_scope_value);
    let source = match request.source {
        CryptoTrustSource::EnterpriseCa | CryptoTrustSource::OsCa => request.source,
        _ => CryptoTrustSource::EnterpriseCa,
    };
    let now = now_ms();
    let mut records = Vec::with_capacity(request.materials.len());
    for (index, material) in request.materials.into_iter().enumerate() {
        validate_public_crypto_material(&material)?;
        records.push(CryptoTrustRecord {
            id: format!("{}-anchor-{}-{index}", source_record_prefix(source), now),
            account_id: account_id.clone(),
            scope,
            scope_value: match scope {
                CryptoTrustScope::Account => account_id.clone(),
                CryptoTrustScope::Contact => normalize_identity(&scope_value),
                CryptoTrustScope::Domain => normalize_domain(&scope_value),
            },
            protocol: Some(CryptoProtocol::Smime),
            kind: CryptoTrustRecordKind::SmimeTrustAnchor,
            material: Some(material),
            signer_ids: Vec::new(),
            issuer_serial_ids: Vec::new(),
            decision: CryptoTrustDecision::Trusted,
            source,
            source_uri: None,
            source_header: None,
            confidence: Some(100),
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
    let backend = active_store().await?;
    let output = records.clone();
    update_locked_snapshot(&backend, move |snapshot| {
        for record in records {
            upsert_crypto_trust_record_in_snapshot(snapshot, record);
        }
        Ok(output)
    })
    .await
}

pub(crate) async fn effective_crypto_verification_options(
    account_id: &str,
    protocol: Option<CryptoProtocol>,
    contact_identities: &[String],
    domain_identities: &[String],
    requested: Option<&CryptoVerificationOptions>,
) -> Result<Option<CryptoVerificationOptions>, MailJniError> {
    let Some(backend) = active_store_optional().await else {
        return Ok(requested.cloned());
    };
    let account_id = normalize_identity(account_id);
    if account_id.is_empty() {
        return Ok(requested.cloned());
    }
    let contacts: HashSet<String> = contact_identities
        .iter()
        .map(|value| normalize_identity(value))
        .filter(|value| !value.is_empty())
        .collect();
    let domains: HashSet<String> = domain_identities
        .iter()
        .map(|value| normalize_domain(value))
        .filter(|value| !value.is_empty())
        .collect();
    let records = with_locked_snapshot(&backend, move |snapshot| {
        let now = now_ms();
        Ok(snapshot
            .crypto_trust_records
            .into_iter()
            .filter(|record| record.account_id == account_id)
            .filter(|record| crypto_trust_record_matches_protocol(record, protocol))
            .filter(|record| crypto_trust_record_matches_scope(record, &contacts, &domains))
            .filter(|record| active_crypto_trust_record(record, now))
            .collect::<Vec<_>>())
    })
    .await?;
    if records.is_empty() {
        return Ok(requested.cloned());
    }

    let mut effective = requested.cloned().unwrap_or(CryptoVerificationOptions {
        materials: Vec::new(),
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    });
    for record in records {
        match record.decision {
            CryptoTrustDecision::Trusted => {
                if let Some(material) = record.material {
                    push_unique_material(&mut effective.materials, material);
                }
                push_unique_strings(&mut effective.trusted_signer_ids, record.signer_ids);
                push_unique_strings(&mut effective.trusted_signer_ids, record.issuer_serial_ids);
            }
            CryptoTrustDecision::Rejected | CryptoTrustDecision::Revoked => {
                push_unique_strings(&mut effective.rejected_signer_ids, record.signer_ids);
                push_unique_strings(&mut effective.rejected_signer_ids, record.issuer_serial_ids);
            }
            CryptoTrustDecision::Pending => {}
        }
    }
    Ok(Some(effective))
}

pub(crate) async fn bootstrap_crypto_trust_candidates(
    account_id: &str,
    raw: &[u8],
    contact_identities: &[String],
    domain_identities: &[String],
    crypto: &MessageCryptoStatus,
) -> Result<(), MailJniError> {
    let Some(backend) = active_store_optional().await else {
        return Ok(());
    };
    let account_id = normalize_identity(account_id);
    if account_id.is_empty() {
        return Ok(());
    }
    let contacts: Vec<String> = contact_identities
        .iter()
        .map(|value| normalize_identity(value))
        .filter(|value| !value.is_empty())
        .collect();
    let domains: Vec<String> = domain_identities
        .iter()
        .map(|value| normalize_domain(value))
        .filter(|value| !value.is_empty())
        .collect();
    let config = current_runtime_config().await;
    let policy = with_locked_snapshot(&backend, {
        let account_id = account_id.clone();
        move |snapshot| {
            Ok(snapshot
                .crypto_trust_policies
                .into_iter()
                .find(|policy| policy.account_id == account_id)
                .unwrap_or_else(|| default_crypto_trust_policy_with_config(account_id, &config)))
        }
    })
    .await?;

    let mut candidates = Vec::with_capacity(contacts.len().saturating_mul(2).saturating_add(1));
    if policy.autocrypt == CryptoTrustDiscoveryMode::PendingOnly {
        candidates.extend(autocrypt_pending_records(&account_id, raw, &contacts));
    }
    if policy.tofu == CryptoTrustDiscoveryMode::PendingOnly
        && let Some(record) = tofu_pending_record(&account_id, &contacts, &domains, crypto)
    {
        candidates.push(record);
    }
    if policy.wkd == CryptoTrustDiscoveryMode::PendingOnly {
        let due_contacts = wkd_due_contacts(&backend, &account_id, &contacts, policy.cache_ttl_ms)
            .await
            .unwrap_or_default();
        for contact in due_contacts {
            candidates.push(
                wkd_pending_record(&account_id, &contact, policy.network_timeout_ms)
                    .await
                    .unwrap_or_else(|error| wkd_failure_record(&account_id, &contact, &error)),
            );
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    update_locked_snapshot(&backend, move |snapshot| {
        for record in candidates {
            if record.decision == CryptoTrustDecision::Pending
                && record.source == CryptoTrustSource::Tofu
                && snapshot_has_non_pending_signer(snapshot, &record.account_id, &record.signer_ids)
            {
                continue;
            }
            merge_discovered_trust_record(snapshot, record);
        }
        Ok(())
    })
    .await
}

mod discovery;
mod records;
mod revocation;

use discovery::{
    autocrypt_pending_records, tofu_pending_record, wkd_due_contacts, wkd_failure_record,
    wkd_pending_record,
};
use records::{
    active_crypto_trust_record, crypto_trust_record_matches_protocol,
    crypto_trust_record_matches_scope, default_crypto_trust_policy_with_config,
    merge_discovered_trust_record, normalize_crypto_trust_policy, normalize_crypto_trust_record,
    normalize_domain, normalize_identity, normalize_scope_value, protocol_record_part,
    push_unique_material, push_unique_strings, record_matches_any_signer,
    snapshot_has_non_pending_signer, source_record_prefix, stable_hash_hex,
    upsert_crypto_trust_record_in_snapshot, validate_crypto_trust_record,
    validate_public_crypto_material,
};
pub(crate) use revocation::apply_crypto_revocation_policy;

#[cfg(test)]
pub(super) use records::{
    compact_header_base64, parse_semicolon_params, unfolded_header_values, wkd_local_part_hash,
};
#[cfg(test)]
pub(super) use revocation::parse_revocation_response;
