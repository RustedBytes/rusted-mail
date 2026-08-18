// storage tests.

#[test]
fn local_store_persists_searches_and_reads_mailbox_state() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("search");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{},"cacheFetchedMessages":true}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        local_upsert_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "messages": [
                    {
                        "accountId": "me@example.com",
                        "mailbox": "INBOX",
                        "uid": 10,
                        "flags": ["\\Seen"],
                        "seen": true,
                        "subject": "Quarterly report",
                        "from": "Alice <alice@example.com>",
                        "to": ["me@example.com"],
                        "preview": "Revenue update",
                        "attachmentCount": 1
                    },
                    {
                        "accountId": "me@example.com",
                        "mailbox": "Archive",
                        "uid": 11,
                        "subject": "Travel",
                        "from": "Bob <bob@example.com>",
                        "to": ["me@example.com"],
                        "deleted": true
                    }
                ]
            })
            .to_string(),
        )
        .await
        .unwrap();

        let matches = local_search_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "mailbox": "INBOX",
                "query": "alice revenue"
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].uid, 10);
        assert_eq!(matches[0].attachment_count, 1);

        local_save_mailbox_state(
            serde_json::json!({
                "accountId": "me@example.com",
                "mailbox": "INBOX",
                "uidValidity": 99,
                "uidNext": 12,
                "highestModSeq": 777,
                "knownUidSet": "10:11"
            })
            .to_string(),
        )
        .await
        .unwrap();
        let state = local_get_mailbox_state("me@example.com".to_string(), "INBOX".to_string())
            .await
            .unwrap();
        assert_eq!(state.uid_validity, Some(99));
        assert_eq!(state.highest_mod_seq, Some(777));

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn local_store_applies_runtime_semantic_limits() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("semantic-limits");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{
                "localStorePath":{},
                "cacheFetchedMessages":true,
                "limits":{{
                    "maxLocalUpsertMessages":2,
                    "defaultLocalSearchLimit":1,
                    "maxLocalSearchLimit":2,
                    "maxOfflinePayloadBytes":4
                }}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        local_upsert_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "messages": [
                    {"accountId": "me@example.com", "mailbox": "INBOX", "uid": 1, "subject": "one"},
                    {"accountId": "me@example.com", "mailbox": "INBOX", "uid": 2, "subject": "two"}
                ]
            })
            .to_string(),
        )
        .await
        .unwrap();

        let default_limited = local_search_messages(
            serde_json::json!({"accountId": "me@example.com", "mailbox": "INBOX"}).to_string(),
        )
        .await
        .unwrap();
        assert_eq!(default_limited.len(), 1);

        let max_limited = local_search_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "mailbox": "INBOX",
                "limit": 50
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(max_limited.len(), 2);

        let error = local_upsert_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "messages": [
                    {"accountId": "me@example.com", "mailbox": "INBOX", "uid": 3},
                    {"accountId": "me@example.com", "mailbox": "INBOX", "uid": 4},
                    {"accountId": "me@example.com", "mailbox": "INBOX", "uid": 5}
                ]
            })
            .to_string(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("maxLocalUpsertMessages"));

        let error = offline_enqueue_operation(
            serde_json::json!({
                "accountId": "me@example.com",
                "kind": "SEND",
                "payloadJson": "12345"
            })
            .to_string(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("maxOfflinePayloadBytes"));

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn local_store_persists_crypto_trust_records_and_filters() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-trust");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "alice-smime",
                    "accountId": "ME@EXAMPLE.COM",
                    "scope": "CONTACT",
                    "scopeValue": "Alice@Example.COM",
                    "protocol": "SMIME",
                    "kind": "SIGNER",
                    "material": {
                        "format": "PEM",
                        "value": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                    },
                    "signerIds": ["sha256:AA-BB"],
                    "issuerSerialIds": ["issuerSerial:abc:01"],
                    "decision": "TRUSTED",
                    "validFromMs": 1,
                    "validUntilMs": 9_999_999_999_999_u64
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        let records = crypto_trust_list(
            serde_json::json!({
                "accountId": "me@example.com",
                "scope": "CONTACT",
                "scopeValue": "alice@example.com",
                "protocol": "SMIME"
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].account_id, "me@example.com");
        assert_eq!(records[0].scope_value, "alice@example.com");
        assert_eq!(records[0].decision, CryptoTrustDecision::Trusted);

        crypto_trust_delete("me@example.com".to_string(), "alice-smime".to_string())
            .await
            .unwrap();
        let records = crypto_trust_list(r#"{"accountId":"me@example.com"}"#.to_string())
            .await
            .unwrap();
        assert!(records.is_empty());
    });
}

#[test]
fn local_store_persists_crypto_trust_policy_and_imports_anchors() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-trust-policy");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        crypto_trust_policy_upsert(
            serde_json::json!({
                "policy": {
                    "accountId": "ME@EXAMPLE.COM",
                    "tofu": "PENDING_ONLY",
                    "autocrypt": "PENDING_ONLY",
                    "wkd": "PENDING_ONLY",
                    "osCaImport": "DISABLED",
                    "revocation": "HARD_FAIL",
                    "networkTimeoutMs": 100,
                    "cacheTtlMs": 60000
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

        let policy = crypto_trust_policy_get("me@example.com".to_string())
            .await
            .unwrap();
        assert_eq!(policy.account_id, "me@example.com");
        assert_eq!(policy.wkd, CryptoTrustDiscoveryMode::PendingOnly);
        assert_eq!(policy.revocation, CryptoRevocationMode::HardFail);
        assert_eq!(policy.network_timeout_ms, 250);

        let imported = crypto_trust_anchors_import(
            serde_json::json!({
                "accountId": "me@example.com",
                "scope": "DOMAIN",
                "scopeValue": "example.com",
                "source": "ENTERPRISE_CA",
                "materials": [
                    {
                        "format": "PEM",
                        "value": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                    }
                ]
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].source, CryptoTrustSource::EnterpriseCa);
        assert_eq!(imported[0].decision, CryptoTrustDecision::Trusted);
        assert_eq!(imported[0].scope_value, "example.com");
    });
}

#[test]
fn local_store_rejects_private_crypto_trust_material() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-trust-private");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        let error = crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "private",
                    "accountId": "me@example.com",
                    "scope": "ACCOUNT",
                    "scopeValue": "",
                    "protocol": "OPENPGP",
                    "kind": "SIGNER",
                    "material": {
                        "format": "ARMORED",
                        "value": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret\n-----END PGP PRIVATE KEY BLOCK-----"
                    },
                    "decision": "TRUSTED"
                }
            })
            .to_string(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("public verification material"));
    });
}

#[test]
fn crypto_trust_resolver_merges_persisted_policy_with_request_options() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-trust-resolver");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "domain-revoked",
                    "accountId": "me@example.com",
                    "scope": "DOMAIN",
                    "scopeValue": "example.com",
                    "protocol": "SMIME",
                    "kind": "SIGNER",
                    "signerIds": ["sha256:revoked"],
                    "decision": "REVOKED"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "account-trusted",
                    "accountId": "me@example.com",
                    "scope": "ACCOUNT",
                    "scopeValue": "",
                    "protocol": "SMIME",
                    "kind": "SMIME_TRUST_ANCHOR",
                    "material": {"format": "PEM", "value": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"},
                    "signerIds": ["sha256:trusted"],
                    "decision": "TRUSTED"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "openpgp-trusted",
                    "accountId": "me@example.com",
                    "scope": "ACCOUNT",
                    "scopeValue": "",
                    "protocol": "OPENPGP",
                    "kind": "SIGNER",
                    "material": {"format": "ARMORED", "value": "-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic\n-----END PGP PUBLIC KEY BLOCK-----"},
                    "signerIds": ["openpgp:abcdef"],
                    "decision": "TRUSTED"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "pending-smime",
                    "accountId": "me@example.com",
                    "scope": "CONTACT",
                    "scopeValue": "alice@example.com",
                    "protocol": "SMIME",
                    "kind": "SIGNER",
                    "signerIds": ["sha256:pending"],
                    "decision": "PENDING",
                    "source": "TOFU"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

        let requested = CryptoVerificationOptions {
            materials: Vec::new(),
            trusted_signer_ids: vec!["request-trusted".to_string()],
            rejected_signer_ids: vec!["request-rejected".to_string()],
            require_signed: true,
            require_valid_signature: true,
            require_trusted_signer: true,
        };
        let effective = effective_crypto_verification_options(
            "me@example.com",
            Some(CryptoProtocol::Smime),
            &["alice@example.com".to_string()],
            &["example.com".to_string()],
            Some(&requested),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(effective.require_signed);
        assert_eq!(effective.materials.len(), 1);
        assert!(effective.trusted_signer_ids.contains(&"request-trusted".to_string()));
        assert!(effective.trusted_signer_ids.contains(&"sha256:trusted".to_string()));
        assert!(
            !effective
                .trusted_signer_ids
                .contains(&"openpgp:abcdef".to_string())
        );
        assert!(
            !effective
                .trusted_signer_ids
                .contains(&"sha256:pending".to_string())
        );
        assert!(effective.rejected_signer_ids.contains(&"request-rejected".to_string()));
        assert!(effective.rejected_signer_ids.contains(&"sha256:revoked".to_string()));

        let trusted = classify_crypto_status_for_test(
            smime_status("sha256:trusted", CryptoSignatureStatus::Valid),
            Some(&effective),
        );
        assert_eq!(trusted.trust_status, CryptoTrustStatus::Trusted);
        assert_eq!(trusted.policy_status, CryptoPolicyStatus::Satisfied);

        let pending = classify_crypto_status_for_test(
            smime_status("sha256:pending", CryptoSignatureStatus::Valid),
            Some(&effective),
        );
        assert_eq!(pending.trust_status, CryptoTrustStatus::Untrusted);
        assert_eq!(pending.policy_status, CryptoPolicyStatus::Failed);

        let revoked = classify_crypto_status_for_test(
            smime_status("sha256:revoked", CryptoSignatureStatus::Valid),
            Some(&effective),
        );
        assert_eq!(revoked.trust_status, CryptoTrustStatus::Rejected);
        assert_eq!(revoked.policy_status, CryptoPolicyStatus::Failed);

        let unknown_key = classify_crypto_status_for_test(
            smime_status("sha256:trusted", CryptoSignatureStatus::UnknownKey),
            Some(&effective),
        );
        assert_eq!(unknown_key.trust_status, CryptoTrustStatus::Unverified);
        assert_eq!(unknown_key.policy_status, CryptoPolicyStatus::Failed);
    });
}

fn smime_status(signer_id: &str, signature_status: CryptoSignatureStatus) -> MessageCryptoStatus {
    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed: true,
        encrypted: false,
        signature_status,
        trust_status: CryptoTrustStatus::Unverified,
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: vec![signer_id.to_string()],
        errors: Vec::new(),
    }
}
