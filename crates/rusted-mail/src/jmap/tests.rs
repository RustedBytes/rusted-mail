use super::*;

#[test]
fn jmap_role_mapping_is_stable() {
    assert!(matches!(role_from_str("inbox").unwrap(), Role::Inbox));
    assert!(matches!(role_from_str("trash").unwrap(), Role::Trash));
    assert_eq!(
        role_to_string(Role::Other("project".to_string())).as_deref(),
        Some("project")
    );
    assert!(matches!(
        role_from_str("bad role"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_email_query_builds_optional_filters() {
    let request: JmapEmailQueryRequest = serde_json::from_str(
        r#"{"inMailbox":"m1","subject":"hello","hasKeyword":"$seen","sort":["SENT_AT"]}"#,
    )
    .unwrap();
    assert!(jmap_email_filter(&request).is_some());
    assert_eq!(jmap_email_sort(&request).unwrap().len(), 1);
}

#[test]
fn jmap_import_size_check_uses_decoded_base64_length() {
    let mut config = RuntimeConfig::default();
    config.limits.max_message_bytes = Some(4);
    assert!(ensure_jmap_import_size("YWJjZA==", &config).is_ok());
    let error = ensure_jmap_import_size("YWJjZGU=", &config).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxMessageBytes"));
}

#[test]
fn jmap_config_validation_rejects_empty_url_and_zero_timeout() {
    let mut config: JmapConfig = serde_json::from_str(
        r#"{
                "url":"https://jmap.example.com/session",
                "credential":{"type":"oAuth","accessToken":"token"},
                "timeoutMs":30000,
                "acceptInvalidCerts":false,
                "trustedHosts":[]
            }"#,
    )
    .unwrap();
    assert!(validate_jmap_config(&config).is_ok());

    config.url = " ".to_string();
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.url = "https://jmap.example.com/session".to_string();
    config.timeout_ms = 0;
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.timeout_ms = 30_000;
    config.url = "http://jmap.example.com/session".to_string();
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.url = "https://127.0.0.1/session".to_string();
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.url = "https://jmap.example.com/session".to_string();
    config.trusted_hosts = vec!["localhost".to_string()];
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_empty_object_if_blank_accepts_blank_json() {
    let request: JmapMailboxQueryRequest = empty_object_if_blank("   ").unwrap();
    assert_eq!(request.role, None);
    assert_eq!(request.name, None);
    assert_eq!(request.parent_id, None);
    assert_eq!(request.is_subscribed, None);
    assert!(!request.sort_by_name);

    let error = empty_object_if_blank::<JmapMailboxQueryRequest>("{bad").unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
}

#[test]
fn jmap_mailbox_filter_combines_supported_fields() {
    let request: JmapMailboxQueryRequest = serde_json::from_str(
        r#"{
                "role":"INBOX",
                "name":"Inbox",
                "parentId":"root",
                "isSubscribed":true,
                "sortByName":true
            }"#,
    )
    .unwrap();
    assert!(jmap_mailbox_filter(&request).unwrap().is_some());

    let invalid_role = JmapMailboxQueryRequest {
        role: Some("bad role".to_string()),
        name: None,
        parent_id: None,
        is_subscribed: None,
        sort_by_name: false,
    };
    assert!(matches!(
        jmap_mailbox_filter(&invalid_role),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_email_filter_ignores_blank_values_and_maps_all_sort_variants() {
    let blank_request: JmapEmailQueryRequest =
        serde_json::from_str(r#"{"inMailbox":" ","text":"","from":"\t","sort":[]}"#).unwrap();
    assert!(jmap_email_filter(&blank_request).is_none());
    assert!(jmap_email_sort(&blank_request).is_none());

    let full_request: JmapEmailQueryRequest = serde_json::from_str(
        r#"{
                "inMailbox":"m1",
                "text":"project",
                "from":"from@example.com",
                "to":"to@example.com",
                "subject":"status",
                "body":"details",
                "hasKeyword":"$seen",
                "notKeyword":"$draft",
                "hasAttachment":true,
                "after":1,
                "before":2,
                "minSize":3,
                "maxSize":4,
                "sort":["RECEIVED_AT","SENT_AT","FROM","TO","SUBJECT","SIZE"]
            }"#,
    )
    .unwrap();
    assert!(jmap_email_filter(&full_request).is_some());
    assert_eq!(jmap_email_sort(&full_request).unwrap().len(), 6);
}

#[test]
fn jmap_role_helpers_default_and_validate_atoms() {
    assert!(matches!(role_from_optional(None).unwrap(), Role::None));
    assert_eq!(
        role_to_string(role_from_str("custom_role").unwrap()).as_deref(),
        Some("custom_role")
    );
    assert!(matches!(
        role_from_str("custom-role"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_default_email_properties_cover_required_model_fields() {
    assert_eq!(default_email_properties().len(), 22);
}

#[tokio::test]
async fn jmap_entrypoints_validate_before_session_lookup() {
    assert!(matches!(
        jmap_close_session(-42).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_email(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_get_mailbox(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_create_mailbox(1, r#"{"name":" "}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_rename_mailbox(1, "m1".to_string(), " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_delete_mailbox(1, " ".to_string(), false).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_set_email_keyword(1, "e1".to_string(), " ".to_string(), true).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_set_email_mailboxes(1, "e1".to_string(), r#"{"mailboxIds":[]}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_destroy_email(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn jmap_entrypoints_return_not_found_for_unknown_session() {
    let session_id = -42;
    assert!(matches!(
        jmap_session_info(session_id).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_refresh_session(session_id).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_list_mailboxes(session_id, "{}".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_query_emails(session_id, "{}".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_email(session_id, "email-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_mailbox(session_id, "mailbox-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_create_mailbox(session_id, r#"{"name":"Projects"}"#.to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_rename_mailbox(session_id, "mailbox-1".to_string(), "Renamed".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_delete_mailbox(session_id, "mailbox-1".to_string(), true).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_import_email(
            session_id,
            r#"{"rawBase64":"SGVsbG8=","mailboxIds":["mailbox-1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_keyword(session_id, "email-1".to_string(), "$seen".to_string(), true).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_keywords(
            session_id,
            "email-1".to_string(),
            r#"{"keywords":["$seen"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_mailboxes(
            session_id,
            "email-1".to_string(),
            r#"{"mailboxIds":["mailbox-1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_destroy_email(session_id, "email-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
}

#[tokio::test]
async fn jmap_open_and_import_validate_requests_before_network_or_session() {
    let missing_username = r#"{
            "url":"https://jmap.example.com/session",
            "credential":{"type":"password","secret":"secret"},
            "timeoutMs":30000,
            "acceptInvalidCerts":false,
            "trustedHosts":[]
        }"#;
    assert!(matches!(
        jmap_open_session(missing_username.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));

    let accept_invalid_certs = r#"{
            "url":"https://jmap.example.com/session",
            "credential":{"type":"oAuth","accessToken":"token"},
            "timeoutMs":30000,
            "acceptInvalidCerts":true,
            "trustedHosts":[]
        }"#;
    assert!(matches!(
        jmap_open_session(accept_invalid_certs.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));

    assert!(matches!(
        jmap_import_email(1, r#"{"rawBase64":"AAAA","mailboxIds":[]}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_import_email(
            1,
            r#"{"rawBase64":"not-valid-base64","mailboxIds":["m1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::InvalidRequest(_))
    ));
}
