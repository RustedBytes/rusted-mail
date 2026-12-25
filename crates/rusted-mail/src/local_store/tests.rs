//! Tests for local persistence, offline projection, and trust metadata.

use super::*;
use crate::models::{AttachmentInfo, MessageCryptoStatus, MessageHeader};

fn record(account_id: &str, mailbox: &str, uid: u32) -> LocalMessageRecord {
    empty_record(account_id, mailbox, uid)
}

fn operation(kind: OfflineOperationKind) -> OfflineOperation {
    OfflineOperation {
        id: 1,
        account_id: "account-1".to_string(),
        kind,
        mailbox: "INBOX".to_string(),
        uid_set: Some("1:2,4".to_string()),
        target_mailbox: None,
        flag: None,
        enabled: Some(true),
        expunge: false,
        payload_json: None,
        base_uid_validity: None,
        base_mod_seq: None,
        status: OfflineOperationStatus::Pending,
        attempts: 0,
        last_error: None,
        created_at_ms: 1,
        updated_at_ms: 1,
    }
}

#[test]
fn offline_projection_marks_flags_moves_and_deletes_matching_messages() {
    let mut snapshot = StoreSnapshot {
        version: 1,
        messages: vec![
            record("account-1", "INBOX", 1),
            record("account-1", "INBOX", 2),
            record("account-1", "INBOX", 4),
            record("account-1", "Archive", 1),
            record("other", "INBOX", 1),
        ],
        mailbox_states: Vec::new(),
        operations: Vec::new(),
        crypto_trust_records: Vec::new(),
        crypto_trust_policies: Vec::new(),
    };

    let mark_read = operation(OfflineOperationKind::MarkRead);
    apply_local_projection(&mut snapshot, &mark_read);
    assert!(
        snapshot
            .messages
            .iter()
            .filter(|message| message.account_id == "account-1" && message.mailbox == "INBOX")
            .all(|message| message.seen && message.flags.contains(&"\\Seen".to_string()))
    );
    assert!(!snapshot.messages[3].seen);

    let mut flag = operation(OfflineOperationKind::Flag);
    flag.flag = Some("flagged".to_string());
    flag.enabled = Some(true);
    apply_local_projection(&mut snapshot, &flag);
    assert!(
        snapshot
            .messages
            .iter()
            .filter(|message| message.account_id == "account-1" && message.mailbox == "INBOX")
            .all(|message| message.flagged && message.flags.contains(&"\\Flagged".to_string()))
    );

    flag.enabled = Some(false);
    apply_local_projection(&mut snapshot, &flag);
    assert!(
        snapshot
            .messages
            .iter()
            .filter(|message| message.account_id == "account-1" && message.mailbox == "INBOX")
            .all(|message| !message.flagged && !message.flags.contains(&"\\Flagged".to_string()))
    );

    let mut delete = operation(OfflineOperationKind::Delete);
    delete.uid_set = Some("2".to_string());
    apply_local_projection(&mut snapshot, &delete);
    let deleted = snapshot
        .messages
        .iter()
        .find(|message| {
            message.account_id == "account-1" && message.mailbox == "INBOX" && message.uid == 2
        })
        .unwrap();
    assert!(deleted.deleted);
    assert!(deleted.flags.contains(&"\\Deleted".to_string()));

    let mut move_operation = operation(OfflineOperationKind::Move);
    move_operation.uid_set = Some("1,4".to_string());
    move_operation.target_mailbox = Some("Projects".to_string());
    apply_local_projection(&mut snapshot, &move_operation);
    assert_eq!(
        snapshot
            .messages
            .iter()
            .filter(|message| message.account_id == "account-1" && message.mailbox == "Projects")
            .count(),
        2
    );
}

#[test]
fn offline_projection_ignores_incomplete_operations() {
    let mut snapshot = StoreSnapshot {
        version: 1,
        messages: vec![record("account-1", "INBOX", 1)],
        mailbox_states: Vec::new(),
        operations: Vec::new(),
        crypto_trust_records: Vec::new(),
        crypto_trust_policies: Vec::new(),
    };
    let original = snapshot.messages[0].clone();

    let mut mark_read = operation(OfflineOperationKind::MarkRead);
    mark_read.uid_set = None;
    apply_local_projection(&mut snapshot, &mark_read);

    let mut flag = operation(OfflineOperationKind::Flag);
    flag.flag = None;
    apply_local_projection(&mut snapshot, &flag);

    let mut move_operation = operation(OfflineOperationKind::Move);
    move_operation.target_mailbox = None;
    apply_local_projection(&mut snapshot, &move_operation);

    apply_local_projection(&mut snapshot, &operation(OfflineOperationKind::SaveDraft));
    apply_local_projection(&mut snapshot, &operation(OfflineOperationKind::Send));

    assert_eq!(snapshot.messages[0], original);
}

#[test]
fn local_store_validation_helpers_report_specific_invalid_requests() {
    let mut message = record("", "INBOX", 1);
    assert!(matches!(
        validate_local_message(&message),
        Err(MailJniError::InvalidRequest(_))
    ));
    message.account_id = "account-1".to_string();
    message.mailbox.clear();
    assert!(matches!(
        validate_local_message(&message),
        Err(MailJniError::InvalidRequest(_))
    ));
    message.mailbox = "INBOX".to_string();
    message.uid = 0;
    assert!(matches!(
        validate_local_message(&message),
        Err(MailJniError::InvalidRequest(_))
    ));

    let bad_state = LocalMailboxState {
        account_id: String::new(),
        mailbox: "INBOX".to_string(),
        uid_validity: None,
        uid_next: None,
        highest_mod_seq: None,
        known_uid_set: String::new(),
        updated_at_ms: 0,
    };
    assert!(matches!(
        validate_mailbox_state(&bad_state),
        Err(MailJniError::InvalidRequest(_))
    ));

    let bad_profile = StoredAccountProfile {
        id: String::new(),
        email: "me@example.com".to_string(),
        display_name: None,
        protocol: json!({}),
        local_store_path: None,
    };
    assert!(matches!(
        validate_account_profile(&bad_profile),
        Err(MailJniError::InvalidRequest(_))
    ));

    let bad_path_profile = StoredAccountProfile {
        id: "account-1".to_string(),
        email: "me@example.com".to_string(),
        display_name: None,
        protocol: json!({}),
        local_store_path: Some("bad\0path".to_string()),
    };
    assert!(matches!(
        validate_account_profile(&bad_path_profile),
        Err(MailJniError::InvalidRequest(_))
    ));

    assert!(
        validate_account_credential_value(&json!({"type":"password","secret":"app-password"}))
            .is_ok()
    );
    assert!(
        validate_account_credential_value(&json!({"type":"oAuth","accessToken":"token"})).is_ok()
    );
    assert!(matches!(
        validate_account_credential_value(&json!({"type":"password","secret":""})),
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        validate_account_credential_value(&json!({"type":"apiKey","secret":"value"})),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn json_store_file_is_regular_and_private() {
    let path = std::env::temp_dir().join(format!(
        "mail-jni-store-hardening-{}-{}.json",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_file(&path);
    ensure_store_file(&path).unwrap();

    let metadata = std::fs::metadata(&path).unwrap();
    assert!(metadata.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn json_store_write_uses_unique_temp_file_without_clobbering_stale_tmp() {
    let path = std::env::temp_dir().join(format!(
        "mail-jni-store-random-temp-{}-{}.json",
        std::process::id(),
        now_ms()
    ));
    let stale_tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&stale_tmp);
    std::fs::write(&stale_tmp, b"do-not-touch").unwrap();

    write_snapshot_at(&path, &StoreSnapshot::default()).unwrap();

    assert!(path.exists());
    assert_eq!(std::fs::read(&stale_tmp).unwrap(), b"do-not-touch");
    let parent = path.parent().unwrap();
    let file_name = path.file_name().unwrap().to_string_lossy();
    let leaked_temp = std::fs::read_dir(parent)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!(".{file_name}.tmp."))
        });
    assert!(!leaked_temp);

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(stale_tmp);
}

#[test]
fn offline_request_validation_covers_each_required_field() {
    let base = r#"{"accountId":"account-1","kind":"MARK_READ","uidSet":"1","enabled":true}"#;
    let valid: OfflineOperationRequest = serde_json::from_str(base).unwrap();
    assert!(validate_offline_request(&valid, 1024).is_ok());

    for payload in [
        r#"{"accountId":"","kind":"MARK_READ","uidSet":"1","enabled":true}"#,
        r#"{"accountId":"account-1","kind":"MARK_READ","enabled":true}"#,
        r#"{"accountId":"account-1","kind":"MARK_READ","uidSet":"1,x","enabled":true}"#,
        r#"{"accountId":"account-1","kind":"MARK_READ","uidSet":"1:100001","enabled":true}"#,
        r#"{"accountId":"account-1","kind":"MARK_READ","uidSet":"1"}"#,
        r#"{"accountId":"account-1","kind":"FLAG","uidSet":"1","enabled":true}"#,
        r#"{"accountId":"account-1","kind":"FLAG","uidSet":"1","flag":"\\Flagged"}"#,
        r#"{"accountId":"account-1","kind":"MOVE","uidSet":"1"}"#,
        r#"{"accountId":"account-1","kind":"DELETE"}"#,
        r#"{"accountId":"account-1","kind":"SAVE_DRAFT"}"#,
        r#"{"accountId":"account-1","kind":"SEND"}"#,
    ] {
        let request: OfflineOperationRequest = serde_json::from_str(payload).unwrap();
        assert!(
            matches!(
                validate_offline_request(&request, 1024),
                Err(MailJniError::InvalidRequest(_))
            ),
            "payload unexpectedly passed validation: {payload}"
        );
    }

    let oversized: OfflineOperationRequest =
        serde_json::from_str(r#"{"accountId":"account-1","kind":"SEND","payloadJson":"12345"}"#)
            .unwrap();
    let error = validate_offline_request(&oversized, 4).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxOfflinePayloadBytes"));
}

#[test]
fn merge_summary_and_body_preserve_cache_fields() {
    let mut record = record("account-1", "INBOX", 42);
    let headers = vec![MessageHeader {
        name: "List-Unsubscribe".to_string(),
        value: "<mailto:unsubscribe@example.com>".to_string(),
    }];
    let summary = MessageSummary {
        seq: 7,
        uid: Some(42),
        flags: vec!["\\Seen".to_string(), "\\Answered".to_string()],
        seen: true,
        answered: true,
        flagged: false,
        deleted: false,
        draft: false,
        size: Some(123),
        internal_date: Some("01-Jul-2026 10:00:00 +0000".to_string()),
        subject: Some("Status".to_string()),
        from: Some("Alice <alice@example.com>".to_string()),
        to: vec!["me@example.com".to_string()],
        cc: vec!["team@example.com".to_string()],
        reply_to: vec!["reply@example.com".to_string()],
        message_id: Some("<m1@example.com>".to_string()),
        headers: headers.clone(),
        list_unsubscribe: vec!["mailto:unsubscribe@example.com".to_string()],
        list_unsubscribe_post: Some("List-Unsubscribe=One-Click".to_string()),
        date: Some("2026-07-01T10:00:00Z".to_string()),
        preview: Some("Preview".to_string()),
        attachment_count: 2,
        crypto: MessageCryptoStatus::default(),
    };
    merge_summary(&mut record, &summary);
    assert!(record.seen);
    assert!(record.answered);
    assert_eq!(record.subject.as_deref(), Some("Status"));
    assert_eq!(record.attachment_count, 2);
    assert!(message_matches_terms(
        &record,
        &normalized_terms("alice preview seen")
    ));

    let body = MessageBody {
        uid: 42,
        subject: Some("Body subject".to_string()),
        from: Some("Bob <bob@example.com>".to_string()),
        to: vec!["me@example.com".to_string()],
        cc: Vec::new(),
        reply_to: Vec::new(),
        message_id: Some("<body@example.com>".to_string()),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        headers,
        list_unsubscribe: Vec::new(),
        list_unsubscribe_post: None,
        date: Some("2026-07-01T11:00:00Z".to_string()),
        text: Some("Plain body".to_string()),
        html: Some("<p>HTML body</p>".to_string()),
        text_parts: vec!["Plain body".to_string()],
        html_parts: vec!["<p>HTML body</p>".to_string()],
        attachments: vec![AttachmentInfo {
            index: 0,
            filename: Some("invoice.pdf".to_string()),
            content_type: Some("application/pdf".to_string()),
            content_id: None,
            size: 10,
            inline: false,
        }],
        crypto: MessageCryptoStatus::default(),
        raw: "raw".to_string(),
    };
    merge_body(&mut record, &body);
    assert_eq!(record.subject.as_deref(), Some("Body subject"));
    assert_eq!(record.text.as_deref(), Some("Plain body"));
    assert_eq!(record.html.as_deref(), Some("<p>HTML body</p>"));
    assert_eq!(record.attachment_count, 1);
    assert!(message_matches_terms(
        &record,
        &normalized_terms("bob plain html")
    ));
}

#[test]
fn uid_and_flag_helpers_normalize_edge_cases() {
    assert_eq!(expand_uid_set_values("3:1,7,*").unwrap(), vec![1, 2, 3, 7]);
    assert_eq!(canonical_flag("seen"), "\\Seen");
    assert_eq!(canonical_flag("\\ANSWERED"), "\\Answered");
    assert_eq!(canonical_flag("$custom"), "$custom");
    assert_eq!(opt_u64_i64(Some(u64::MAX)), Some(i64::MAX));
    assert_eq!(opt_u64_i64(None), None);

    let mut message = record("account-1", "INBOX", 1);
    set_flag(&mut message, "draft", true);
    set_flag(&mut message, "draft", true);
    assert!(message.draft);
    assert_eq!(
        message
            .flags
            .iter()
            .filter(|flag| flag.as_str() == "\\Draft")
            .count(),
        1
    );
    set_flag(&mut message, "\\Draft", false);
    assert!(!message.draft);
    assert!(!message.flags.contains(&"\\Draft".to_string()));
}

#[test]
fn autocrypt_header_parser_extracts_folded_params() {
    let raw = b"From: Alice <alice@example.com>\r\nAutocrypt: addr=alice@example.com;\r\n keydata=QUJDRA==; prefer-encrypt=mutual\r\n\r\nbody";
    let headers = unfolded_header_values(raw, "autocrypt");
    assert_eq!(headers.len(), 1);
    let params = parse_semicolon_params(&headers[0]);
    assert_eq!(params.get("addr").unwrap(), "alice@example.com");
    assert_eq!(
        compact_header_base64(params.get("keydata").unwrap()),
        "QUJDRA=="
    );
}

#[test]
fn wkd_hash_uses_zbase32_sha1_shape() {
    assert_eq!(
        wkd_local_part_hash("hu"),
        "y4aesc1sggkcmsr7oqatue1hrghhhugz"
    );
}

#[test]
fn revocation_response_parser_classifies_mock_statuses() {
    assert_eq!(
        parse_revocation_response(b"OCSP Response: good"),
        CryptoRevocationStatus::Good
    );
    assert_eq!(
        parse_revocation_response(b"revoked certificate"),
        CryptoRevocationStatus::Revoked
    );
    assert_eq!(
        parse_revocation_response(b"unknown"),
        CryptoRevocationStatus::Unknown
    );
    assert_eq!(
        parse_revocation_response(b"\x30\x03\x01"),
        CryptoRevocationStatus::Unsupported
    );
}

#[test]
fn offline_move_does_not_shadow_a_message_already_cached_in_the_target() {
    let mut moved = record("account-1", "INBOX", 1);
    moved.subject = Some("moved".to_string());
    let mut archived = record("account-1", "Archive", 1);
    archived.subject = Some("archived".to_string());
    let mut snapshot = StoreSnapshot {
        messages: vec![moved, record("account-1", "INBOX", 2), archived],
        ..StoreSnapshot::default()
    };
    let mut operation = operation(OfflineOperationKind::Move);
    operation.target_mailbox = Some("Archive".to_string());

    apply_local_projection(&mut snapshot, &operation);

    let mut archive: Vec<_> = snapshot
        .messages
        .iter()
        .map(|message| {
            (
                message.mailbox.as_str(),
                message.uid,
                message.subject.as_deref(),
            )
        })
        .collect();
    archive.sort_unstable();
    assert_eq!(
        archive,
        [("Archive", 1, Some("archived")), ("Archive", 2, None)]
    );

    // Moving to the same mailbox must not treat messages as their own collision.
    operation.mailbox = "Archive".to_string();
    apply_local_projection(&mut snapshot, &operation);
    assert_eq!(snapshot.messages.len(), 2);
}

async fn turso_test_store(name: &str) -> (PathBuf, Arc<TursoStore>) {
    let path = std::env::temp_dir().join(format!(
        "rusted-mail-{name}-{}-{}.db",
        std::process::id(),
        now_ms()
    ));
    let store = open_turso_local(&TursoStoreConfig {
        path: Some(path.to_string_lossy().into_owned()),
        hex_key: Some("0123456789abcdef".repeat(4)),
        cipher: "aegis256".to_string(),
        cloud: None,
    })
    .await
    .unwrap();
    (path, Arc::new(store))
}

fn remove_turso_test_store(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-info"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

fn snapshot_with_messages(count: u32) -> StoreSnapshot {
    StoreSnapshot {
        messages: (1..=count)
            .map(|uid| record("account-1", "INBOX", uid))
            .collect(),
        operations: vec![operation(OfflineOperationKind::MarkRead)],
        ..StoreSnapshot::default()
    }
}

async fn write_test_snapshot(
    store: &Arc<TursoStore>,
    snapshot: StoreSnapshot,
) -> Result<(), MailJniError> {
    write_snapshot_to_backend(
        LOCAL_STORE_IO.lock().await,
        &StoreBackend::Turso(Arc::clone(store)),
        snapshot,
    )
    .await
}

#[tokio::test]
async fn failed_turso_write_keeps_the_previous_snapshot() {
    let (path, store) = turso_test_store("rollback").await;
    write_test_snapshot(&store, snapshot_with_messages(3))
        .await
        .unwrap();

    // The last table written is missing, so the write fails after the message
    // and operation tables were already replaced.
    let drop_policies = "ALTER TABLE crypto_trust_policies RENAME TO hidden";
    store.conn.execute(drop_policies, ()).await.unwrap();
    write_test_snapshot(&store, StoreSnapshot::default())
        .await
        .unwrap_err();
    let restore_policies = "ALTER TABLE hidden RENAME TO crypto_trust_policies";
    store.conn.execute(restore_policies, ()).await.unwrap();

    let snapshot = read_turso_snapshot(&store).await.unwrap();
    assert_eq!(snapshot.messages.len(), 3);
    assert_eq!(snapshot.operations.len(), 1);
    write_test_snapshot(&store, snapshot_with_messages(1))
        .await
        .unwrap();
    remove_turso_test_store(&path);
}

#[tokio::test]
async fn cancelled_turso_write_stays_atomic_and_leaves_the_store_usable() {
    let (path, store) = turso_test_store("cancel").await;
    write_test_snapshot(&store, snapshot_with_messages(3))
        .await
        .unwrap();

    for polls in 1..20 {
        let mut write = Box::pin(write_test_snapshot(&store, snapshot_with_messages(40)));
        for _ in 0..polls {
            if futures_util::poll!(&mut write).is_ready() {
                break;
            }
            tokio::task::yield_now().await;
        }
        drop(write);

        let _guard = LOCAL_STORE_IO.lock().await;
        assert!(store.conn.is_autocommit().unwrap());
        let snapshot = read_turso_snapshot(&store).await.unwrap();
        assert!([3, 40].contains(&snapshot.messages.len()));
        assert_eq!(snapshot.operations.len(), 1);
    }
    write_test_snapshot(&store, snapshot_with_messages(1))
        .await
        .unwrap();
    remove_turso_test_store(&path);
}
