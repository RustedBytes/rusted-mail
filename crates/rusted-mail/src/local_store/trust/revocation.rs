//! Revocation support for persisted cryptographic trust.

use super::{
    CryptoPolicyStatus, CryptoProtocol, CryptoRevocationMode, CryptoRevocationStatus,
    CryptoTrustDecision, CryptoTrustPolicy, CryptoTrustRecord, CryptoTrustSource,
    CryptoTrustStatus, MAX_REVOCATION_RESPONSE_BYTES, MailJniError, MessageCryptoStatus, Policy,
    active_store_optional, current_runtime_config, default_crypto_trust_policy_with_config,
    limited_response_bytes, normalize_identity, now_ms, parse_public_https_url,
    record_matches_any_signer, reqwest_client_builder_with_config, update_locked_snapshot,
    upsert_crypto_trust_record_in_snapshot, with_locked_snapshot,
};

pub(crate) async fn apply_crypto_revocation_policy(
    account_id: &str,
    crypto: &mut MessageCryptoStatus,
) -> Result<(), MailJniError> {
    if crypto.protocol != Some(CryptoProtocol::Smime)
        || crypto.signature_status != crate::models::CryptoSignatureStatus::Valid
    {
        return Ok(());
    }
    let Some(backend) = active_store_optional().await else {
        return Ok(());
    };
    let account_id = normalize_identity(account_id);
    if account_id.is_empty() {
        return Ok(());
    }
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
    if policy.revocation == CryptoRevocationMode::Disabled {
        return Ok(());
    }
    let matching_records = with_locked_snapshot(&backend, {
        let account_id = account_id.clone();
        let signer_ids = crypto.signer_ids.clone();
        move |snapshot| {
            Ok(snapshot
                .crypto_trust_records
                .into_iter()
                .filter(|record| record.account_id == account_id)
                .filter(|record| {
                    matches!(
                        record.source,
                        CryptoTrustSource::Ocsp | CryptoTrustSource::Crl
                    )
                })
                .filter(|record| record_matches_any_signer(record, &signer_ids))
                .collect::<Vec<_>>())
        }
    })
    .await?;
    if matching_records.is_empty() {
        return Ok(());
    }

    let CryptoRevocationUpdate {
        records,
        revoked,
        hard_failure,
    } = refresh_crypto_revocation_records(matching_records, &policy, now_ms()).await;
    if !records.is_empty() {
        let updated = records;
        update_locked_snapshot(&backend, move |snapshot| {
            for record in updated {
                upsert_crypto_trust_record_in_snapshot(snapshot, record);
            }
            Ok(())
        })
        .await?;
    }
    apply_crypto_revocation_result(crypto, revoked, hard_failure);
    Ok(())
}

struct CryptoRevocationUpdate {
    records: Vec<CryptoTrustRecord>,
    revoked: bool,
    hard_failure: Option<String>,
}

async fn refresh_crypto_revocation_records(
    records: Vec<CryptoTrustRecord>,
    policy: &CryptoTrustPolicy,
    now: u64,
) -> CryptoRevocationUpdate {
    let mut update = CryptoRevocationUpdate {
        records: Vec::with_capacity(records.len()),
        revoked: false,
        hard_failure: None,
    };
    for record in records {
        refresh_crypto_revocation_record(record, policy, now, &mut update).await;
    }
    update
}

async fn refresh_crypto_revocation_record(
    mut record: CryptoTrustRecord,
    policy: &CryptoTrustPolicy,
    now: u64,
    update: &mut CryptoRevocationUpdate,
) {
    if record
        .revocation_next_check_at_ms
        .is_some_and(|next| next > now)
    {
        update.revoked |= record.revocation_status == CryptoRevocationStatus::Revoked;
        return;
    }

    match fetch_revocation_status(&record, policy.network_timeout_ms).await {
        Ok(status) => apply_revocation_fetch_success(&mut record, status, policy, now, update),
        Err(error) => apply_revocation_fetch_error(&mut record, &error, policy, now, update),
    }
    update.records.push(record);
}

fn apply_revocation_fetch_success(
    record: &mut CryptoTrustRecord,
    status: CryptoRevocationStatus,
    policy: &CryptoTrustPolicy,
    now: u64,
    update: &mut CryptoRevocationUpdate,
) {
    record.revocation_status = status;
    record.revocation_checked_at_ms = Some(now);
    record.revocation_next_check_at_ms = Some(now.saturating_add(policy.cache_ttl_ms));
    record.revocation_error = None;
    if status == CryptoRevocationStatus::Revoked {
        record.decision = CryptoTrustDecision::Revoked;
        update.revoked = true;
    }
}

fn apply_revocation_fetch_error(
    record: &mut CryptoTrustRecord,
    error: &MailJniError,
    policy: &CryptoTrustPolicy,
    now: u64,
    update: &mut CryptoRevocationUpdate,
) {
    record.revocation_status = CryptoRevocationStatus::NetworkError;
    record.revocation_checked_at_ms = Some(now);
    record.revocation_next_check_at_ms = Some(now.saturating_add(policy.cache_ttl_ms));
    record.revocation_error = Some(error.to_string());
    if policy.revocation == CryptoRevocationMode::HardFail {
        update.hard_failure = Some(error.to_string());
    }
}

fn apply_crypto_revocation_result(
    crypto: &mut MessageCryptoStatus,
    revoked: bool,
    hard_failure: Option<String>,
) {
    if revoked {
        crypto.trust_status = CryptoTrustStatus::Rejected;
        crypto.policy_status = CryptoPolicyStatus::Failed;
        crypto
            .errors
            .push("crypto revocation policy rejected signer".to_string());
    } else if let Some(error) = hard_failure {
        crypto.policy_status = CryptoPolicyStatus::Failed;
        crypto
            .errors
            .push(format!("crypto revocation hard-fail: {error}"));
    }
}

async fn fetch_revocation_status(
    record: &CryptoTrustRecord,
    timeout_ms: u64,
) -> Result<CryptoRevocationStatus, MailJniError> {
    let Some(uri) = &record.source_uri else {
        return Ok(CryptoRevocationStatus::Unsupported);
    };
    let url = parse_public_https_url(uri, "revocation URL")?;
    let config = current_runtime_config().await;
    let builder = reqwest::Client::builder().redirect(Policy::none());
    let client =
        reqwest_client_builder_with_config(builder, &config, Some(timeout_ms.clamp(250, 30_000)))?
            .build()
            .map_err(|error| MailJniError::Network(error.to_string()))?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| MailJniError::Network(error.to_string()))?;
    let body =
        limited_response_bytes(response, MAX_REVOCATION_RESPONSE_BYTES, "revocation body").await?;
    Ok(parse_revocation_response(&body))
}

pub(crate) fn parse_revocation_response(body: &[u8]) -> CryptoRevocationStatus {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    if text.contains("revoked") {
        CryptoRevocationStatus::Revoked
    } else if text.contains("good") || text.contains("valid") {
        CryptoRevocationStatus::Good
    } else if text.contains("unknown") {
        CryptoRevocationStatus::Unknown
    } else {
        CryptoRevocationStatus::Unsupported
    }
}
