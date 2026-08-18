// runtime tests.

#[test]
fn error_envelope_is_stable() {
    let json = error_envelope(MailJniError::NotFound);
    assert!(json.contains("\"ok\":false"));
    assert!(json.contains("NOT_FOUND"));

    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "NOT_FOUND");
    assert_eq!(parsed["error"]["message"], "session not found");
}

#[test]
fn success_envelope_wraps_values() {
    let _guard = crate::test_support::global_state_test_guard();
    let json = success_envelope(OpenSessionResponse { session_id: 42 });
    assert!(json.contains("\"ok\":true"));
    assert!(json.contains("\"sessionId\":42"));

    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["value"]["sessionId"], 42);
}

#[test]
fn success_envelope_returns_internal_error_when_serialization_fails() {
    let _guard = crate::test_support::global_state_test_guard();

    struct BrokenSerialize;

    impl Serialize for BrokenSerialize {
        fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            Err(S::Error::custom("intentional failure"))
        }
    }

    let json = success_envelope(BrokenSerialize);
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "INTERNAL");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("failed to serialize response")
    );
}

#[test]
fn success_envelope_returns_internal_error_when_response_limit_is_exceeded() {
    let _guard = crate::test_support::global_state_test_guard();
    let original = max_response_bytes();
    set_max_response_bytes(32);
    let json = success_envelope("this response is too large to return to Java");
    set_max_response_bytes(original);

    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "INTERNAL");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("maxResponseBytes")
    );
    assert!(!json.contains("this response is too large"));
}

#[test]
fn copy_result_serializes_for_android() {
    let _guard = crate::test_support::global_state_test_guard();
    let json = success_envelope(CopyResult {
        target_mailbox: "Archive".to_string(),
        copied: true,
        response: "A001 OK COPY completed".to_string(),
    });
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["value"]["targetMailbox"], "Archive");
    assert_eq!(parsed["value"]["copied"], true);
    assert_eq!(parsed["value"]["response"], "A001 OK COPY completed");
}

#[test]
fn capability_dto_maps_backend_fields() {
    let _guard = crate::test_support::global_state_test_guard();
    let backend = Capabilities {
        imap4rev1: true,
        idle: true,
        namespace: true,
        quota: true,
        sort: true,
        thread: true,
        move_ext: true,
        uidplus: true,
        compress_deflate: true,
        auth_xoauth2: true,
        ..Default::default()
    };
    let capabilities = ImapCapabilities::from(&backend);
    assert!(capabilities.imap4rev1);
    assert!(capabilities.idle);
    assert!(capabilities.namespace);
    assert!(capabilities.quota);
    assert!(capabilities.sort);
    assert!(capabilities.thread);
    assert!(capabilities.move_ext);
    assert!(capabilities.uidplus);
    assert!(capabilities.compress_deflate);
    assert!(capabilities.auth_xoauth2);
    assert!(!capabilities.imap4rev2);

    let json = success_envelope(capabilities);
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["value"]["moveExt"], true);
    assert_eq!(parsed["value"]["authXoauth2"], true);
    assert_eq!(parsed["value"]["namespace"], true);
    assert_eq!(parsed["value"]["compressDeflate"], true);
}

#[test]
fn app_logger_event_json_is_stable() {
    let mut fields = Map::new();
    fields.insert("operation".to_string(), Value::String("send".to_string()));
    fields.insert("operation_id".to_string(), Value::from(7));
    fields.insert(
        "accessToken".to_string(),
        Value::String("token-value".to_string()),
    );
    fields.insert(
        "attachmentBase64".to_string(),
        Value::String("payload".to_string()),
    );

    let json = log_event_json(
        "INFO",
        "mail_jni::runtime",
        "operation completed".to_string(),
        fields,
    );
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["level"], "INFO");
    assert_eq!(parsed["target"], "mail_jni::runtime");
    assert_eq!(parsed["message"], "operation completed");
    assert_eq!(parsed["fields"]["operation"], "send");
    assert_eq!(parsed["fields"]["operation_id"], 7);
    assert_eq!(parsed["fields"]["accessToken"], "[REDACTED]");
    assert_eq!(parsed["fields"]["attachmentBase64"], "[REDACTED]");
}

#[test]
fn tracing_filter_normalizes_level_names() {
    assert_eq!(normalize_filter("debug"), "rusted_mail=debug");
    assert_eq!(normalize_filter("TRACE"), "rusted_mail=TRACE");
    assert_eq!(
        normalize_filter("rusted_mail=debug,tokio=warn"),
        "rusted_mail=debug,tokio=warn"
    );
}

#[test]
fn app_logger_redacts_nested_sensitive_json_fields() {
    let mut nested = Map::new();
    nested.insert(
        "password".to_string(),
        Value::String("super-secret".to_string()),
    );
    nested.insert(
        "headers".to_string(),
        serde_json::json!({
            "Authorization": "Bearer token",
            "Subject": "visible"
        }),
    );
    nested.insert(
        "attachments".to_string(),
        serde_json::json!([
            {
                "name": "invoice.pdf",
                "base64": "payload"
            }
        ]),
    );

    let mut fields = Map::new();
    fields.insert("request".to_string(), Value::Object(nested));

    let json = log_event_json(
        "DEBUG",
        "mail_jni::mail",
        "request prepared".to_string(),
        fields,
    );
    let parsed: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["fields"]["request"]["password"], "[REDACTED]");
    assert_eq!(
        parsed["fields"]["request"]["headers"]["Authorization"],
        "[REDACTED]"
    );
    assert_eq!(parsed["fields"]["request"]["headers"]["Subject"], "visible");
    assert_eq!(
        parsed["fields"]["request"]["attachments"][0]["base64"],
        "[REDACTED]"
    );
    assert_eq!(
        parsed["fields"]["request"]["attachments"][0]["name"],
        "invoice.pdf"
    );
}

#[test]
fn app_logger_redacts_secrets_embedded_in_messages_and_generic_strings() {
    let mut fields = Map::new();
    fields.insert(
        "status".to_string(),
        Value::String("Authorization: Bearer ya29.real-token".to_string()),
    );
    fields.insert(
        "diagnostic".to_string(),
        Value::String(
            r#"password="super-secret" authToken=turso-token remoteEncryptionKeyBase64=abc123 api_key=api-real client_secret: client-real set-cookie: session=ses-real"#
                .to_string(),
        ),
    );

    let json = log_event_json(
        "WARN",
        "mail_jni::auth",
        "login failed access_token=ya29.msg-token secret: msg-secret Authorization: Basic basic-real -----BEGIN PRIVATE KEY-----\nkey-real\n-----END PRIVATE KEY-----".to_string(),
        fields,
    );
    let parsed: Value = serde_json::from_str(&json).unwrap();
    let serialized = parsed.to_string();
    for leaked in [
        "ya29.real-token",
        "super-secret",
        "turso-token",
        "abc123",
        "api-real",
        "client-real",
        "ses-real",
        "ya29.msg-token",
        "msg-secret",
        "basic-real",
        "key-real",
    ] {
        assert!(
            !serialized.contains(leaked),
            "logger output leaked secret: {leaked}"
        );
    }
    assert!(
        parsed["fields"]["status"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    assert!(parsed["message"].as_str().unwrap().contains("[REDACTED]"));
}

#[test]
fn oauth_refresh_without_provider_returns_none() {
    assert_eq!(
        refresh_oauth_access_token("me@example.com", "me@example.com"),
        None
    );
}

#[test]
fn session_entrypoints_return_not_found_for_unknown_session() {
    RUNTIME.block_on(async {
        let session_id = -9_999;
        let uid_json = r#"{"mailbox":"INBOX","uidSet":"1:2"}"#.to_string();
        let send_json = r#"{"to":["to@example.com"],"subject":"Hello","text":"Body"}"#.to_string();

        assert!(matches!(
            close_session(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            list_mailboxes(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            list_subscribed_mailboxes(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            discover_special_folders(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            capabilities(session_id, false).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            namespace(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            select_mailbox(session_id, "INBOX".to_string(), true).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            fetch_messages(session_id, "{}".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            fetch_message_body(session_id, 1, String::new()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            fetch_attachment(session_id, 1, 0, String::new()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            search_messages(session_id, "{}".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            sorted_search_messages(session_id, r#"{"criteria":["DATE"]}"#.to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            thread_messages(session_id, "{}".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            mark_read(session_id, uid_json.clone(), true).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            flag_messages(session_id, uid_json.clone(), "\\Flagged".to_string(), true).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            move_messages(session_id, uid_json.clone(), "Archive".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            copy_messages(session_id, uid_json.clone(), "Archive".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            archive_messages(session_id, uid_json.clone()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            mark_spam(session_id, uid_json.clone()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            move_to_trash(session_id, uid_json.clone()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            delete_messages(session_id, uid_json.clone(), false).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            expunge_mailbox(session_id).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            create_mailbox(session_id, "Projects".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            delete_mailbox(session_id, "Projects".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            rename_mailbox(session_id, "Old".to_string(), "New".to_string()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            send_mail(session_id, send_json.clone()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            send_and_save(session_id, send_json.clone()).await,
            Err(MailJniError::NotFound)
        ));
        assert!(matches!(
            save_draft(session_id, send_json).await,
            Err(MailJniError::NotFound)
        ));
    });
}

#[test]
fn check_smtp_connection_validates_before_connecting() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        set_runtime_config("{}".to_string()).await.unwrap();

        // Malformed JSON is rejected.
        assert!(matches!(
            check_smtp_connection("{".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));

        // An account without an SMTP server config is rejected.
        let no_smtp = r#"{
            "email": "user@domain.tld",
            "username": "user@domain.tld",
            "credential": {"type": "password", "secret": "secret"},
            "imap": {"host": "imap.domain.tld", "port": 993}
        }"#;
        assert!(matches!(
            check_smtp_connection(no_smtp.to_string()).await,
            Err(MailJniError::InvalidRequest(message)) if message.contains("SMTP server config")
        ));

        // A port outside security.allowedPorts is rejected before any network access.
        set_runtime_config(r#"{"security":{"allowedPorts":[993,465]}}"#.to_string())
            .await
            .unwrap();
        let bad_port = r#"{
            "email": "user@domain.tld",
            "username": "user@domain.tld",
            "credential": {"type": "password", "secret": "secret"},
            "imap": {"host": "imap.domain.tld", "port": 993},
            "smtp": {"host": "smtp.domain.tld", "port": 2525}
        }"#;
        assert!(matches!(
            check_smtp_connection(bad_port.to_string()).await,
            Err(MailJniError::InvalidRequest(message)) if message.contains("port")
        ));

        set_runtime_config("{}".to_string()).await.unwrap();
    });
}

#[test]
fn session_entrypoints_validate_bad_requests_before_session_lookup() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        set_runtime_config("{}".to_string()).await.unwrap();

        assert!(matches!(
            open_session("{".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            offline_replay_queue(-1, "account".to_string(), 0).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            mailbox_stats(-1, " ".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            sync_mailbox(-1, r#"{"mailbox":""}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            sync_mailbox(-1, r#"{"knownUidSet":"1,x"}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            mailbox_quota(-1, String::new()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            wait_for_mailbox_changes(-1, r#"{"timeoutMs":0}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            wait_for_mailbox_changes(-1, r#"{"maxEvents":0}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            fetch_attachment_chunk(-1, 1, 0, "{".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            fetch_messages(-1, r#"{"uidSet":"1 EXPUNGE"}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            sorted_search_messages(-1, r#"{"criteria":["DATE"],"charset":"UTF 8"}"#.to_string())
                .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            thread_messages(-1, r#"{"charset":"UTF 8"}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            copy_messages(
                -1,
                r#"{"mailbox":"INBOX","uidSet":"1,x"}"#.to_string(),
                "Archive".to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            copy_messages(
                -1,
                r#"{"mailbox":"INBOX","uidSet":"1"}"#.to_string(),
                " ".to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            move_messages(
                -1,
                r#"{"mailbox":"INBOX","uidSet":"1,x"}"#.to_string(),
                "Archive".to_string()
            )
            .await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            create_mailbox(-1, " ".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            delete_mailbox(-1, " ".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            rename_mailbox(-1, String::new(), "New".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            rename_mailbox(-1, "Old".to_string(), String::new()).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            subscribe_mailbox(-1, " ".to_string(), true).await,
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            send_mail(-1, "{".to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));

        set_runtime_config(r#"{"maxAttachmentBytes":1}"#.to_string())
            .await
            .unwrap();
        let oversized_send = serde_json::json!({
            "to": ["to@example.com"],
            "subject": "Attachment",
            "text": "Body",
            "attachments": [{
                "filename": "file.txt",
                "contentType": "text/plain",
                "base64": "QUJD"
            }]
        })
        .to_string();
        assert!(matches!(
            send_mail(-1, oversized_send.clone()).await,
            Err(MailJniError::InvalidRequest(_))
        ));

        let attachment_path = std::env::temp_dir().join(format!(
            "mail-jni-attachment-policy-{}.txt",
            std::process::id()
        ));
        fs::write(&attachment_path, b"ok").unwrap();
        let path_send = serde_json::json!({
            "to": ["to@example.com"],
            "subject": "Attachment",
            "text": "Body",
            "attachments": [{
                "filename": "file.txt",
                "contentType": "text/plain",
                "path": attachment_path.to_string_lossy()
            }]
        })
        .to_string();

        set_runtime_config(r#"{"sending":{"allowAttachmentPaths":false}}"#.to_string())
            .await
            .unwrap();
        let error = send_mail(-1, path_send.clone()).await.unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("attachment paths are disabled"));

        let allowed_root =
            std::env::temp_dir().join(format!("mail-jni-attachment-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&allowed_root);
        fs::create_dir_all(&allowed_root).unwrap();
        let root_file = allowed_root.join("not-a-directory");
        fs::write(&root_file, b"root").unwrap();
        set_runtime_config(format!(
            r#"{{"sending":{{"attachmentRoot":{}}}}}"#,
            serde_json::to_string(&root_file.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();
        let error = send_mail(-1, path_send.clone()).await.unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(
            error
                .to_string()
                .contains("sending.attachmentRoot must be a directory")
        );

        set_runtime_config(format!(
            r#"{{"sending":{{"attachmentRoot":{}}}}}"#,
            serde_json::to_string(&allowed_root.to_string_lossy()).unwrap()
        ))
        .await
        .unwrap();
        let error = send_mail(-1, path_send).await.unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("sending.attachmentRoot"));

        let _ = fs::remove_file(attachment_path);
        let _ = fs::remove_dir_all(allowed_root);

        set_runtime_config(r#"{"maxAttachmentBytes":1}"#.to_string())
            .await
            .unwrap();
        assert!(matches!(
            fetch_attachment_chunk(-1, 1, 0, r#"{"length":2}"#.to_string()).await,
            Err(MailJniError::InvalidRequest(_))
        ));

        set_runtime_config("{}".to_string()).await.unwrap();
    });
}

#[test]
fn parses_runtime_config() {
    let config: RuntimeConfig =
        serde_json::from_str(r#"{"timeoutMs":5000,"maxAttachmentBytes":1024,"logLevel":"debug"}"#)
            .unwrap();
    assert_eq!(config.timeout_ms, 5000);
    assert_eq!(config.max_attachment_bytes, 1024);
    assert_eq!(config.log_level.as_deref(), Some("debug"));
    assert!(config.dns_servers.is_empty());

    let defaults: RuntimeConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(
        defaults.max_attachment_bytes,
        default_max_attachment_bytes()
    );
}

#[test]
fn parses_nested_runtime_config_overrides() {
    let config: RuntimeConfig = serde_json::from_str(
        r#"{
            "dnsServers":["1.1.1.1"],
            "logLevel":"info",
            "network":{
                "dnsServers":["9.9.9.9"],
                "requestTimeoutMs":10000,
                "allowedPorts":[993,587],
                "privateNetworkAllowlist":["mail.internal.example"]
            },
            "security":{
                "privateNetworkAllowlist":["10.0.0.10"]
            },
            "limits":{
                "maxAttachmentBytes":4096,
                "maxMessageBytes":8192,
                "maxFetchLimit":25,
                "maxLocalUpsertMessages":25,
                "defaultLocalSearchLimit":10,
                "maxLocalSearchLimit":40,
                "maxOfflinePayloadBytes":8192
            },
            "fetch":{
                "attachmentChunkBytes":1024,
                "summaryPreviewStrategy":"BOUNDED",
                "summaryPreviewBytes":2048
            },
            "logging":{
                "logLevel":"debug"
            }
        }"#,
    )
    .unwrap();

    assert_eq!(config.effective_dns_servers(), &["9.9.9.9".to_string()]);
    assert_eq!(config.effective_timeout_ms(), 30_000);
    assert_eq!(config.network.request_timeout_ms, Some(10_000));
    assert_eq!(config.effective_max_attachment_bytes(), 4096);
    assert_eq!(config.effective_max_message_bytes(), Some(8192));
    assert_eq!(config.effective_max_local_upsert_messages(), 25);
    assert_eq!(config.effective_default_local_search_limit(), 10);
    assert_eq!(config.effective_max_local_search_limit(), 40);
    assert_eq!(config.effective_max_offline_payload_bytes(), 8192);
    assert_eq!(config.effective_attachment_chunk_bytes(), 1024);
    assert_eq!(
        config.fetch.summary_preview_strategy,
        Some(SummaryPreviewStrategy::Bounded)
    );
    assert_eq!(config.effective_summary_preview_bytes(), 2048);
    assert_eq!(config.effective_log_level(), Some("debug"));
    assert_eq!(config.effective_allowed_ports(), vec![993, 587]);
    assert_eq!(
        config.effective_private_network_allowlist(),
        vec!["10.0.0.10", "mail.internal.example"]
    );
}

#[test]
fn runtime_config_accepts_and_validates_custom_dns_servers() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let config: RuntimeConfig =
            serde_json::from_str(r#"{"dnsServers":["1.1.1.1","[2606:4700:4700::1111]:5353"]}"#)
                .unwrap();
        assert_eq!(config.dns_servers.len(), 2);

        set_runtime_config(r#"{"dnsServers":["1.1.1.1:5353"]}"#.to_string())
            .await
            .unwrap();

        let error = set_runtime_config(r#"{"dnsServers":["dns.example.com"]}"#.to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("dnsServers"));

        set_runtime_config("{}".to_string()).await.unwrap();
    });
}

#[test]
fn runtime_config_rejects_zero_limits() {
    let _guard = crate::test_support::global_state_test_guard();
    RUNTIME.block_on(async {
        let error = set_runtime_config(r#"{"timeoutMs":0}"#.to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("timeoutMs"));

        let error = set_runtime_config(r#"{"maxAttachmentBytes":0}"#.to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("maxAttachmentBytes"));

        let error = set_runtime_config(r#"{"fetch":{"summaryPreviewBytes":0}}"#.to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("fetch.summaryPreviewBytes"));

        let error = set_runtime_config(r#"{"limits":{"maxLocalUpsertMessages":0}}"#.to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("limits.maxLocalUpsertMessages"));

        let error = set_runtime_config(
            r#"{"limits":{"defaultLocalSearchLimit":20,"maxLocalSearchLimit":10}}"#.to_string(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("limits.defaultLocalSearchLimit"));
    });
}

#[test]
fn provider_preset_maps_common_domains() {
    let gmail = provider_preset("person@gmail.com").unwrap();
    assert_eq!(gmail.provider, "Gmail");
    assert_eq!(gmail.imap.host, "imap.gmail.com");
    assert_eq!(gmail.smtp.host, "smtp.gmail.com");
    assert!(matches!(gmail.imap.tls, TlsMode::Tls));

    let outlook = provider_preset("outlook.com").unwrap();
    assert_eq!(outlook.provider, "Outlook");
    assert_eq!(outlook.smtp.port, 587);
    assert!(matches!(outlook.smtp.tls, TlsMode::StartTls));
    assert!(provider_preset("unknown.example").is_none());
}

