// trust tests.

#[test]
fn crypto_revocation_policy_rejects_insecure_local_url_before_network() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-revocation-live");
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
                    "accountId": "me@example.com",
                    "revocation": "SOFT_FAIL",
                    "networkTimeoutMs": 1000,
                    "cacheTtlMs": 60000
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        crypto_trust_upsert(
            serde_json::json!({
                "record": {
                    "id": "ocsp-alice",
                    "accountId": "me@example.com",
                    "scope": "ACCOUNT",
                    "scopeValue": "",
                    "protocol": "SMIME",
                    "kind": "SIGNER",
                    "signerIds": ["sha256:alice"],
                    "decision": "PENDING",
                    "source": "OCSP",
                    "sourceUri": "http://127.0.0.1/ocsp"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

        let mut crypto = MessageCryptoStatus {
            protocol: Some(CryptoProtocol::Smime),
            signed: true,
            encrypted: false,
            signature_status: CryptoSignatureStatus::Valid,
            trust_status: CryptoTrustStatus::Unknown,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: vec!["sha256:alice".to_string()],
            errors: Vec::new(),
        };
        apply_crypto_revocation_policy("me@example.com", &mut crypto)
            .await
            .unwrap();

        assert_eq!(crypto.trust_status, CryptoTrustStatus::Unknown);
        assert_eq!(crypto.policy_status, CryptoPolicyStatus::NotConfigured);
        assert!(crypto.errors.is_empty());
    });
}

#[test]
fn offline_queue_projects_pending_mutations_into_local_cache() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("offline");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        local_upsert_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "messages": [{
                    "accountId": "me@example.com",
                    "mailbox": "INBOX",
                    "uid": 20,
                    "subject": "Needs action",
                    "from": "Alice <alice@example.com>",
                    "to": ["me@example.com"]
                }]
            })
            .to_string(),
        )
        .await
        .unwrap();

        let operation = offline_enqueue_operation(
            serde_json::json!({
                "accountId": "me@example.com",
                "kind": "MARK_READ",
                "mailbox": "INBOX",
                "uidSet": "20",
                "enabled": true,
                "baseUidValidity": 99,
                "baseModSeq": 777
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(operation.id, 1);
        assert!(matches!(
            operation.status,
            crate::models::OfflineOperationStatus::Pending
        ));

        let cached = local_get_message("me@example.com".to_string(), "INBOX".to_string(), 20)
            .await
            .unwrap();
        assert!(cached.seen);
        assert!(cached.flags.contains(&"\\Seen".to_string()));

        let pending = offline_list_operations(
            "me@example.com".to_string(),
            Some(crate::models::OfflineOperationStatus::Pending),
        )
        .await
        .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].base_mod_seq, Some(777));

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn local_store_search_paginates_filters_deleted_and_deletes_messages() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("search-pagination");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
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
                        "uid": 1,
                        "subject": "Alpha",
                        "text": "project status",
                        "date": "2024-01-01T00:00:00Z"
                    },
                    {
                        "accountId": "me@example.com",
                        "mailbox": "INBOX",
                        "uid": 2,
                        "subject": "Beta",
                        "text": "project status",
                        "date": "2024-01-02T00:00:00Z",
                        "deleted": true
                    },
                    {
                        "accountId": "me@example.com",
                        "mailbox": "Archive",
                        "uid": 3,
                        "subject": "Gamma",
                        "text": "project status",
                        "date": "2024-01-03T00:00:00Z"
                    }
                ]
            })
            .to_string(),
        )
        .await
        .unwrap();

        let visible = local_search_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "query": "project",
                "limit": 10
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(
            visible
                .iter()
                .map(|message| message.uid)
                .collect::<Vec<_>>(),
            vec![3, 1]
        );

        let with_deleted = local_search_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "mailbox": "INBOX",
                "query": "project",
                "includeDeleted": true,
                "offset": 1,
                "limit": 1
            })
            .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(with_deleted.len(), 1);
        assert_eq!(with_deleted[0].uid, 1);

        local_delete_message("me@example.com".to_string(), "INBOX".to_string(), 1)
            .await
            .unwrap();
        assert!(matches!(
            local_get_message("me@example.com".to_string(), "INBOX".to_string(), 1)
                .await
                .unwrap_err(),
            MailJniError::NotFound
        ));

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn local_store_validates_invalid_requests_and_missing_configuration() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        set_runtime_config("{}".to_string()).await.unwrap();

        assert!(matches!(
            local_search_messages(r#"{"accountId":"","query":"x"}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            local_upsert_messages(r#"{"accountId":"","messages":[]}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            local_get_mailbox_state("missing@example.com".to_string(), "INBOX".to_string())
                .await
                .unwrap_err(),
            MailJniError::InvalidRequest(_)
        ));

        let path = local_store_test_path("validation");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        assert!(matches!(
            local_upsert_messages(
                serde_json::json!({
                    "accountId":"me@example.com",
                    "messages":[{"accountId":"me@example.com","mailbox":"","uid":1}]
                })
                .to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            local_get_message("me@example.com".to_string(), "INBOX".to_string(), 999)
                .await
                .unwrap_err(),
            MailJniError::NotFound
        ));
        assert_eq!(
            local_delete_message("me@example.com".to_string(), "INBOX".to_string(), 999)
                .await
                .unwrap()["deleted"],
            false
        );

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn json_backend_rejects_account_store_and_sync_operations() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("json-account-backend");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        assert!(matches!(
            account_list().await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            account_get("account-1".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            account_credential("account-1".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            account_delete("account-1".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            account_update_credential(
                "account-1".to_string(),
                r#"{"type":"password","secret":"new"}"#.to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            account_upsert(
                serde_json::json!({
                    "profile": {
                        "id": "account-1",
                        "email": "me@example.com",
                        "protocol": {"type":"imapSmtp","username":"me@example.com","imap":{"host":"imap.example.com","port":993,"tls":"Tls"}}
                    },
                    "credential": {"type":"password","secret":"secret"}
                })
                .to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            store_sync_push().await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            store_sync_pull().await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            store_sync_checkpoint().await,
            Err(MailJniError::InvalidRequest(_))
        ));

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn turso_store_config_validation_reports_specific_errors() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("turso-validation");
        remove_turso_files(&path);

        let missing_path = set_runtime_config(
            r#"{"localStoreBackend":"tursoEncrypted","tursoStore":{"hexKey":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}"#
                .to_string(),
        )
        .await
        .unwrap_err();
        assert!(missing_path.to_string().contains("path is required"));

        let bad_key = set_runtime_config(format!(
            r#"{{"localStoreBackend":"tursoEncrypted","tursoStore":{{"path":{},"hexKey":"abc"}}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(bad_key.to_string().contains("64 ASCII hex"));

        let bad_cipher = set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoEncrypted",
                "tursoStore":{{"path":{},"hexKey":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","cipher":"rot13"}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(bad_cipher.to_string().contains("unsupported local Turso cipher"));

        let missing_cloud = set_runtime_config(format!(
            r#"{{"localStoreBackend":"tursoCloudSync","tursoStore":{{"path":{}}}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(missing_cloud.to_string().contains("cloud is required"));

        let empty_remote = set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoCloudSync",
                "tursoStore":{{"path":{},"cloud":{{"remoteUrl":"","authToken":"token","remoteEncryptionKeyBase64":"key"}}}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(empty_remote.to_string().contains("remoteUrl"));

        let empty_token = set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoCloudSync",
                "tursoStore":{{"path":{},"cloud":{{"remoteUrl":"libsql://example.turso.io","authToken":"","remoteEncryptionKeyBase64":"key"}}}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(empty_token.to_string().contains("authToken"));

        let feature_validation = set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoCloudSync",
                "tursoStore":{{"path":{},"cloud":{{"remoteUrl":"libsql://example.turso.io","authToken":"token","remoteEncryptionKeyBase64":"key","remoteEncryptionCipher":"rot13"}}}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        #[cfg(not(feature = "turso-native-sync"))]
        assert!(feature_validation.to_string().contains("turso-native-sync"));
        #[cfg(feature = "turso-native-sync")]
        assert!(feature_validation.to_string().contains("unknown cipher"));

        set_runtime_config("{}".to_string()).await.unwrap();
        remove_turso_files(&path);
    });
}

#[test]
fn turso_encrypted_store_persists_accounts_credentials_and_cascades_delete() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("turso-account");
        remove_turso_files(&path);
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoEncrypted",
                "tursoStore":{{"path":{},"hexKey":"{}","cipher":"aegis256"}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap(),
            key
        ))
        .await
        .unwrap();

        account_upsert(
            serde_json::json!({
                "profile": {
                    "id": "account-1",
                    "email": "me@example.com",
                    "displayName": "Me",
                    "protocol": {
                        "type": "imapSmtp",
                        "username": "me@example.com",
                        "imap": {"host":"imap.example.com","port":993,"tls":"Tls","timeoutMs":30000}
                    }
                },
                "credential": {"type":"password","secret":"app-password"}
            })
            .to_string(),
        )
        .await
        .unwrap();

        let record = account_get("account-1".to_string()).await.unwrap();
        assert_eq!(record.profile.email, "me@example.com");
        assert_eq!(record.profile.display_name.as_deref(), Some("Me"));
        let credential = account_credential("account-1".to_string()).await.unwrap();
        assert_eq!(credential["secret"], "app-password");

        local_upsert_messages(
            serde_json::json!({
                "accountId": "account-1",
                "messages": [{
                    "accountId": "account-1",
                    "mailbox": "INBOX",
                    "uid": 1,
                    "subject": "cached"
                }]
            })
            .to_string(),
        )
        .await
        .unwrap();

        set_runtime_config("{}".to_string()).await.unwrap();
        set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoEncrypted",
                "tursoStore":{{"path":{},"hexKey":"{}","cipher":"aegis256"}}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap(),
            key
        ))
        .await
        .unwrap();
        assert_eq!(
            account_get("account-1".to_string())
                .await
                .unwrap()
                .profile
                .email,
            "me@example.com"
        );

        account_delete("account-1".to_string()).await.unwrap();
        assert!(matches!(
            account_get("account-1".to_string()).await.unwrap_err(),
            MailJniError::NotFound
        ));
        assert!(matches!(
            local_get_message("account-1".to_string(), "INBOX".to_string(), 1)
                .await
                .unwrap_err(),
            MailJniError::NotFound
        ));

        set_runtime_config("{}".to_string()).await.unwrap();
        remove_turso_files(&path);
    });
}

#[test]
fn turso_cloud_credential_sync_requires_remote_encryption_config() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("turso-cloud-missing-key");
        remove_turso_files(&path);
        let error = set_runtime_config(format!(
            r#"{{
                "localStoreBackend":"tursoCloudSync",
                "tursoStore":{{
                    "path":{},
                    "cloud":{{"remoteUrl":"https://example.turso.io","authToken":"token"}}
                }}
            }}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("remoteEncryptionKeyBase64"));
        set_runtime_config("{}".to_string()).await.unwrap();
        remove_turso_files(&path);
    });
}

#[test]
fn account_delete_removes_mail_cached_under_an_unshared_email() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("turso-email-cache");
        remove_turso_files(&path);
        set_runtime_config(
            serde_json::json!({
                "localStoreBackend": "tursoEncrypted",
                "tursoStore": {
                    "path": path,
                    "hexKey": "0123456789abcdef".repeat(4),
                    "cipher": "aegis256"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
        for id in ["work", "personal"] {
            account_upsert(
                serde_json::json!({
                    "profile": {"id": id, "email": "Me@example.com", "protocol": {}},
                    "credential": {"type": "password", "secret": "app-password"}
                })
                .to_string(),
            )
            .await
            .unwrap();
        }
        // Fetched mail is cached under the session email, not the account ID.
        local_upsert_messages(
            serde_json::json!({
                "accountId": "me@example.com",
                "messages": [{"accountId": "me@example.com", "mailbox": "INBOX", "uid": 1}]
            })
            .to_string(),
        )
        .await
        .unwrap();
        let cached = || local_get_message("me@example.com".to_string(), "INBOX".to_string(), 1);

        account_delete("work".to_string()).await.unwrap();
        assert!(cached().await.is_ok(), "the other account shares this mail");
        account_delete("personal".to_string()).await.unwrap();
        assert!(matches!(cached().await, Err(MailJniError::NotFound)));

        set_runtime_config("{}".to_string()).await.unwrap();
        remove_turso_files(&path);
    });
}

#[test]
fn uid_validity_change_invalidates_cached_messages() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("uid-validity");
        let _ = fs::remove_file(&path);
        set_runtime_config(serde_json::json!({ "localStorePath": path }).to_string())
            .await
            .unwrap();
        let account = "me@example.com";
        let save_state = |uid_validity: u64| {
            local_save_mailbox_state(
                serde_json::json!({
                    "accountId": account, "mailbox": "INBOX",
                    "uidValidity": uid_validity, "knownUidSet": ""
                })
                .to_string(),
            )
        };
        let message = |mailbox: &str, uid: u32, uid_validity: Option<u64>| {
            serde_json::json!({
                "accountId": account, "mailbox": mailbox, "uid": uid,
                "uidValidity": uid_validity, "text": "old body"
            })
        };
        let summary: crate::models::MessageSummary =
            summary_from_fetch(1, Some(1), Vec::new(), None, None, None);
        let get = |mailbox: &str, uid: u32| {
            local_get_message(account.to_string(), mailbox.to_string(), uid)
        };

        save_state(99).await.unwrap();
        local_upsert_messages(
            serde_json::json!({
                "accountId": account,
                "messages": [
                    message("INBOX", 1, None),
                    message("INBOX", 2, Some(100)),
                    message("Archive", 1, None)
                ]
            })
            .to_string(),
        )
        .await
        .unwrap();

        // Same validity: a summary keeps the cached body and records the validity.
        crate::local_store::cache_summaries(account, "INBOX", std::slice::from_ref(&summary)).await;
        let cached = get("INBOX", 1).await.unwrap();
        assert_eq!(cached.text.as_deref(), Some("old body"));
        assert_eq!(cached.uid_validity, Some(99));
        save_state(99).await.unwrap();
        assert!(get("INBOX", 1).await.is_ok());

        // A record known to belong to another validity is replaced, not merged.
        crate::local_store::cache_summaries(
            account,
            "INBOX",
            &[crate::models::MessageSummary {
                uid: Some(2),
                ..summary
            }],
        )
        .await;
        assert_eq!(get("INBOX", 2).await.unwrap().text, None);

        // New validity: only this mailbox is purged.
        save_state(100).await.unwrap();
        assert!(matches!(
            get("INBOX", 1).await,
            Err(MailJniError::NotFound)
        ));
        assert!(get("Archive", 1).await.is_ok());

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn offline_ids_stay_above_operations_added_by_store_sync() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("offline-ids");
        let _ = fs::remove_file(&path);
        set_runtime_config(serde_json::json!({ "localStorePath": path }).to_string())
            .await
            .unwrap();
        let enqueue = || {
            offline_enqueue_operation(
                r#"{"accountId":"a","kind":"DELETE","uidSet":"1"}"#.to_string(),
            )
        };
        assert_eq!(enqueue().await.unwrap().id, 1);

        // Another device's operation arrives behind the process-local counter.
        let mut store: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let mut remote = store["operations"][0].clone();
        remote["id"] = 2.into();
        store["operations"].as_array_mut().unwrap().push(remote);
        fs::write(&path, store.to_string()).unwrap();

        assert_eq!(enqueue().await.unwrap().id, 3);
        assert_eq!(enqueue().await.unwrap().id, 4);

        set_runtime_config("{}".to_string()).await.unwrap();
        let _ = fs::remove_file(path);
    });
}

#[test]
fn rediscovered_autocrypt_key_keeps_the_user_decision() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let path = local_store_test_path("crypto-trust-rediscovery");
        let _ = fs::remove_file(&path);
        set_runtime_config(format!(
            r#"{{"localStorePath":{}}}"#,
            serde_json::to_string(&path.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();

        let keydata = autocrypt_test_keydata();
        let raw = format!(
            "From: alice@example.com\r\nAutocrypt: addr=alice@example.com; keydata={keydata}\r\n\r\nhi\r\n"
        );
        let discover = || async {
            crate::local_store::bootstrap_crypto_trust_candidates(
                "me@example.com",
                raw.as_bytes(),
                &["alice@example.com".to_string()],
                &["example.com".to_string()],
                &MessageCryptoStatus::default(),
            )
            .await
            .unwrap();
            let records = crypto_trust_list(r#"{"accountId":"me@example.com"}"#.to_string())
                .await
                .unwrap();
            assert_eq!(records.len(), 1, "{records:?}");
            records.into_iter().next().unwrap()
        };

        let mut record = discover().await;
        assert_eq!(record.decision, crate::models::CryptoTrustDecision::Pending);
        for decision in [
            crate::models::CryptoTrustDecision::Rejected,
            crate::models::CryptoTrustDecision::Trusted,
        ] {
            record.decision = decision;
            crypto_trust_upsert(serde_json::json!({ "record": record }).to_string())
                .await
                .unwrap();
            assert_eq!(discover().await.decision, decision);
        }
    });
}

#[cfg(feature = "crypto-openpgp")]
fn autocrypt_test_keydata() -> String {
    use sequoia_openpgp::serialize::SerializeInto as _;

    let cert = openpgp_test_cert("alice@example.com");
    base64::engine::general_purpose::STANDARD.encode(cert.to_vec().expect("serialize cert"))
}

#[cfg(not(feature = "crypto-openpgp"))]
fn autocrypt_test_keydata() -> String {
    base64::engine::general_purpose::STANDARD.encode(b"key")
}
