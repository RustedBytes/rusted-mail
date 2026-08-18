// configuration tests.

#[test]
fn parses_account_config_without_leaking_secret_in_debug_assertions() {
    let json = r#"{
        "email":"me@example.com",
        "username":"me@example.com",
        "credential":{"type":"password","secret":"secret"},
        "imap":{"host":"imap.example.com","port":993,"tls":"tls"},
        "smtp":{"host":"smtp.example.com","port":465,"tls":"tls"}
    }"#;
    let account: AccountConfig = serde_json::from_str(json).unwrap();
    assert_eq!(account.email, "me@example.com");
    assert!(matches!(account.credential, Credential::Password { .. }));
    assert_eq!(account.credential.kind(), "password");
    let debug = format!("{account:?}");
    assert!(!debug.contains("\"secret\""));
    assert!(!debug.contains("secret,"));
    assert!(debug.contains("[REDACTED]"));

    let oauth: AccountConfig = serde_json::from_str(
        r#"{
            "email":"me@example.com",
            "username":"me@example.com",
            "credential":{"type":"oAuth","accessToken":"ya29.real-token"},
            "imap":{"host":"imap.example.com","port":993,"tls":"tls"}
        }"#,
    )
    .unwrap();
    let debug = format!("{oauth:?}");
    assert!(!debug.contains("ya29.real-token"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn request_defaults_are_android_friendly() {
    let fetch: FetchQuery = serde_json::from_str("{}").unwrap();
    assert_eq!(fetch.mailbox, "INBOX");
    assert_eq!(fetch.uid_set, "1:*");
    assert_eq!(fetch.limit, 50);
    assert!(fetch.include_preview);
    let fast_fetch: FetchQuery = serde_json::from_str(r#"{"includePreview":false}"#).unwrap();
    assert!(!fast_fetch.include_preview);

    let body: BodyOptions = serde_json::from_str("{}").unwrap();
    assert_eq!(body.mailbox, "INBOX");
    assert!(!body.mark_seen);
    assert!(body.include_raw);
    let body_without_raw: BodyOptions = serde_json::from_str(r#"{"includeRaw":false}"#).unwrap();
    assert!(!body_without_raw.include_raw);

    let search: SearchRequest = serde_json::from_str(r#"{"query":"unseen"}"#).unwrap();
    assert_eq!(search.mailbox, "INBOX");
    assert_eq!(search.query, "unseen");
    assert_eq!(search.from, None);

    let uid: UidSetRequest = serde_json::from_str(r#"{"uidSet":"1,2,3"}"#).unwrap();
    assert_eq!(uid.mailbox, "INBOX");
    assert_eq!(uid.uid_set, "1,2,3");

    let idle: IdleRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(idle.mailbox, "INBOX");
    assert_eq!(idle.timeout_ms, 60_000);
    assert_eq!(idle.max_events, 20);

    let sort: SortRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(sort.search.mailbox, "INBOX");
    assert_eq!(
        search_query_from_request(&sort.search).unwrap().build(),
        "ALL"
    );
    assert_eq!(sort_criteria_from_request(&sort).unwrap(), "DATE");
    assert_eq!(sort.charset, "UTF-8");

    let thread: ThreadRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(thread.search.mailbox, "INBOX");
    assert_eq!(
        search_query_from_request(&thread.search).unwrap().build(),
        "ALL"
    );
    assert_eq!(
        thread_algorithm_from_request(&thread).unwrap(),
        "REFERENCES"
    );
    assert_eq!(thread.charset, "UTF-8");

    let sync: SyncRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(sync.mailbox, "INBOX");
    assert_eq!(sync.known_uid_validity, None);
    assert_eq!(sync.last_uid, None);
    assert_eq!(sync.last_mod_seq, None);
    assert!(sync.known_uid_set.is_empty());
}

#[test]
fn summary_fetch_items_supports_preview_and_header_only_modes() {
    assert_eq!(
        summary_fetch_items(true),
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.16384>)"
    );
    assert_eq!(
        summary_fetch_items(false),
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])"
    );

    let mut full_body = RuntimeConfig::default();
    full_body.fetch.summary_preview_strategy = Some(SummaryPreviewStrategy::FullBody);
    assert_eq!(
        summary_fetch_items_with_config_for_test(true, &full_body),
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])"
    );

    let mut header_only = RuntimeConfig::default();
    header_only.fetch.summary_preview_strategy = Some(SummaryPreviewStrategy::HeaderOnly);
    assert_eq!(
        summary_fetch_items_with_config_for_test(true, &header_only),
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])"
    );

    let mut bounded = RuntimeConfig::default();
    bounded.fetch.summary_preview_strategy = Some(SummaryPreviewStrategy::Bounded);
    bounded.fetch.summary_preview_bytes = Some(2048);
    assert_eq!(
        summary_fetch_items_with_config_for_test(true, &bounded),
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.2048>)"
    );
}

#[test]
fn parses_starttls_and_oauth_account_config() {
    let json = r#"{
        "email":"me@example.com",
        "username":"me@example.com",
        "credential":{"type":"oAuth","accessToken":"token"},
        "imap":{"host":"imap.example.com","port":143,"tls":"startTls"},
        "smtp":{"host":"smtp.example.com","port":587,"tls":"startTls","timeoutMs":1000}
    }"#;
    let account: AccountConfig = serde_json::from_str(json).unwrap();
    assert!(matches!(account.credential, Credential::OAuth { .. }));
    assert_eq!(account.credential.kind(), "oauth");
    assert!(matches!(account.imap.tls, TlsMode::StartTls));
    let smtp = account.smtp.unwrap();
    assert!(matches!(smtp.tls, TlsMode::StartTls));
    assert_eq!(smtp.timeout_ms, 1000);
}

#[test]
fn smtp_oauth_transport_builder_accepts_xoauth2() {
    RUNTIME.block_on(async {
        let account = AccountConfig {
            email: "me@example.com".to_string(),
            username: "me@example.com".to_string(),
            credential: Credential::OAuth {
                access_token: "token".to_string(),
            },
            imap: ServerConfig {
                host: "imap.example.com".to_string(),
                port: 993,
                tls: TlsMode::Tls,
                timeout_ms: default_timeout_ms(),
            },
            smtp: None,
        };
        let smtp = ServerConfig {
            host: "smtp.example.com".to_string(),
            port: 465,
            tls: TlsMode::Tls,
            timeout_ms: default_timeout_ms(),
        };
        let _transport = build_smtp_transport(&account, &smtp).unwrap();
    });
}

#[test]
fn smtp_password_transport_builder_accepts_starttls() {
    RUNTIME.block_on(async {
        let account = account_with_credential(Credential::Password {
            secret: "app-password".to_string(),
        });
        let smtp = ServerConfig {
            host: "smtp.example.com".to_string(),
            port: 587,
            tls: TlsMode::StartTls,
            timeout_ms: default_timeout_ms(),
        };
        let _transport = build_smtp_transport(&account, &smtp).unwrap();
    });
}

