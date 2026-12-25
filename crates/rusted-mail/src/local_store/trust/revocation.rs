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

impl CryptoRevocationUpdate {
    /// Applies a fresh or cached status. Under `HARD_FAIL` only a positive
    /// answer is acceptable: a status that could not be determined must not
    /// pass (RFC 5280 section 6.3.3 calls it UNDETERMINED).
    fn apply(
        &mut self,
        status: CryptoRevocationStatus,
        error: Option<&str>,
        policy: &CryptoTrustPolicy,
    ) {
        if status == CryptoRevocationStatus::Revoked {
            self.revoked = true;
        } else if status != CryptoRevocationStatus::Good
            && policy.revocation == CryptoRevocationMode::HardFail
        {
            self.hard_failure = Some(error.map_or_else(
                || format!("revocation status could not be determined ({status:?})"),
                ToString::to_string,
            ));
        }
    }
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
        update.apply(
            record.revocation_status,
            record.revocation_error.as_deref(),
            policy,
        );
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
    }
    update.apply(status, None, policy);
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
    update.apply(
        record.revocation_status,
        record.revocation_error.as_deref(),
        policy,
    );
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
    if !response.status().is_success() {
        return Err(MailJniError::Network(format!(
            "revocation HTTP status {}",
            response.status()
        )));
    }
    let body =
        limited_response_bytes(response, MAX_REVOCATION_RESPONSE_BYTES, "revocation body").await?;
    Ok(parse_revocation_response(&body))
}

/// Classifies a plain-text status such as `good` or `revoked certificate`.
///
/// DER and PEM encoded OCSP responses and CRLs are not parsed. They are
/// `Unsupported`, as is any other document that merely contains these words.
pub(crate) fn parse_revocation_response(body: &[u8]) -> CryptoRevocationStatus {
    let Some(text) = std::str::from_utf8(body)
        .ok()
        .map(|text| text.trim().to_ascii_lowercase())
        .filter(|text| !text.contains(|ch: char| ch == '<' || ch == '-' || is_binary(ch)))
    else {
        return CryptoRevocationStatus::Unsupported;
    };
    let words: Vec<&str> = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let has = |word: &str| words.contains(&word);
    if has("revoked") {
        CryptoRevocationStatus::Revoked
    } else if has("unknown") {
        CryptoRevocationStatus::Unknown
    } else if (has("good") || has("valid")) && !has("not") && !has("no") {
        CryptoRevocationStatus::Good
    } else {
        CryptoRevocationStatus::Unsupported
    }
}

fn is_binary(ch: char) -> bool {
    ch.is_control() && !ch.is_ascii_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CryptoSignatureStatus, CryptoTrustRecordKind, CryptoTrustScope};

    const NOW: u64 = 1_000;

    fn policy(revocation: CryptoRevocationMode) -> CryptoTrustPolicy {
        CryptoTrustPolicy {
            revocation,
            ..super::super::records::default_crypto_trust_policy("me@example.com".to_string())
        }
    }

    fn record(status: CryptoRevocationStatus, next_check_at_ms: Option<u64>) -> CryptoTrustRecord {
        CryptoTrustRecord {
            id: "ocsp-alice".to_string(),
            account_id: "me@example.com".to_string(),
            scope: CryptoTrustScope::Account,
            scope_value: "me@example.com".to_string(),
            protocol: Some(CryptoProtocol::Smime),
            kind: CryptoTrustRecordKind::Signer,
            material: None,
            signer_ids: vec!["sha256:alice".to_string()],
            issuer_serial_ids: Vec::new(),
            decision: CryptoTrustDecision::Pending,
            source: CryptoTrustSource::Ocsp,
            source_uri: None,
            source_header: None,
            confidence: None,
            revocation_status: status,
            revocation_checked_at_ms: None,
            revocation_next_check_at_ms: next_check_at_ms,
            revocation_error: None,
            valid_from_ms: None,
            valid_until_ms: None,
            supersedes_record_id: None,
            superseded_by_record_id: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    async fn policy_status_after_refresh(
        mode: CryptoRevocationMode,
        record: CryptoTrustRecord,
    ) -> CryptoPolicyStatus {
        let update = refresh_crypto_revocation_records(vec![record], &policy(mode), NOW).await;
        let mut crypto = MessageCryptoStatus {
            signature_status: CryptoSignatureStatus::Valid,
            policy_status: CryptoPolicyStatus::Satisfied,
            ..MessageCryptoStatus::default()
        };
        apply_crypto_revocation_result(&mut crypto, update.revoked, update.hard_failure);
        crypto.policy_status
    }

    #[tokio::test]
    async fn hard_fail_accepts_only_a_good_status() {
        for (status, soft, hard) in [
            (CryptoRevocationStatus::Good, true, true),
            (CryptoRevocationStatus::Revoked, false, false),
            (CryptoRevocationStatus::NetworkError, true, false),
            (CryptoRevocationStatus::Unknown, true, false),
            (CryptoRevocationStatus::Unsupported, true, false),
            (CryptoRevocationStatus::NotChecked, true, false),
        ] {
            for (mode, accepted) in [
                (CryptoRevocationMode::SoftFail, soft),
                (CryptoRevocationMode::HardFail, hard),
            ] {
                let cached = record(status, Some(NOW + 1));
                assert_eq!(
                    policy_status_after_refresh(mode, cached).await
                        == CryptoPolicyStatus::Satisfied,
                    accepted,
                    "cached {status:?} under {mode:?}"
                );
            }
        }
        // A refreshed record without a source URI is Unsupported.
        let refreshed = record(CryptoRevocationStatus::NotChecked, None);
        assert_eq!(
            policy_status_after_refresh(CryptoRevocationMode::HardFail, refreshed).await,
            CryptoPolicyStatus::Failed
        );
    }

    #[test]
    fn only_plain_status_text_is_classified() {
        for body in [
            &b"invalid request"[..],
            b"not valid",
            b"<html><body>good morning</body></html>",
            b"-----BEGIN X509 CRL-----",
            // DER naming an issuer whose name contains a status word.
            b"\x30\x0a\x0c\x08 good CA",
        ] {
            assert_eq!(
                parse_revocation_response(body),
                CryptoRevocationStatus::Unsupported,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            parse_revocation_response(b"valid\n"),
            CryptoRevocationStatus::Good
        );
    }
}
