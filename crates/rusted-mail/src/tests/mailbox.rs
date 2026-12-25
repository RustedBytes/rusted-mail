// mailbox tests.

#[test]
fn special_folder_target_returns_none_when_missing() {
    let folders = special_folders(&parse_mailbox_list(
        br#"* LIST (\HasNoChildren) "/" "INBOX""#,
    ));
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Archive),
        None
    );
}

#[test]
fn special_folder_discovery_keeps_explicit_attributes_over_name_guesses() {
    let raw = br#"* LIST (\HasNoChildren \Sent) "/" "Actually Sent"
* LIST (\HasNoChildren) "/" "Sent Mail"
"#;
    let folders = special_folders(&parse_mailbox_list(raw));
    assert_eq!(folders.sent.as_deref(), Some("Actually Sent"));
}

#[test]
fn mailbox_list_parser_handles_empty_response() {
    let mailboxes = parse_mailbox_list(b"\r\n");
    assert!(mailboxes.is_empty());
}

#[test]
fn mailbox_status_parser_extracts_common_sync_fields() {
    let stats = parse_mailbox_status(
        br#"* STATUS "Projects \"A\"" (MESSAGES 12 RECENT 1 UIDNEXT 44 UIDVALIDITY 99 UNSEEN 3 HIGHESTMODSEQ 777)
A0001 OK STATUS done
"#,
        "INBOX",
    );
    assert_eq!(stats.mailbox, "Projects \"A\"");
    assert_eq!(stats.messages, Some(12));
    assert_eq!(stats.recent, Some(1));
    assert_eq!(stats.uid_next, Some(44));
    assert_eq!(stats.uid_validity, Some(99));
    assert_eq!(stats.unseen, Some(3));
    assert_eq!(stats.highest_mod_seq, Some(777));
    assert!(stats.raw.contains("STATUS"));
}

#[test]
fn mailbox_status_parser_uses_fallback_for_missing_status_line() {
    let stats = parse_mailbox_status(b"A0001 OK STATUS done\r\n", "INBOX");
    assert_eq!(stats.mailbox, "INBOX");
    assert_eq!(stats.messages, None);
    assert_eq!(stats.unseen, None);
}

#[test]
fn mailbox_quota_parser_extracts_roots_and_resources() {
    let quota = parse_mailbox_quota(
        br##"* QUOTAROOT "INBOX" "" "#user/example"
* QUOTA "" (STORAGE 10 512 MESSAGE 2 100)
* QUOTA "#user/example" (STORAGE 20 1024)
A0001 OK GETQUOTAROOT done
"##,
        "INBOX",
    );
    assert_eq!(quota.mailbox, "INBOX");
    assert_eq!(
        quota.roots,
        vec![String::new(), "#user/example".to_string()]
    );
    assert_eq!(quota.resources.len(), 3);
    assert_eq!(quota.resources[0].root, "");
    assert_eq!(quota.resources[0].name, "STORAGE");
    assert_eq!(quota.resources[0].usage, 10);
    assert_eq!(quota.resources[0].limit, 512);
    assert_eq!(quota.resources[1].name, "MESSAGE");
    assert_eq!(quota.resources[2].root, "#user/example");
    assert!(quota.raw.contains("QUOTAROOT"));
}

#[test]
fn mailbox_quota_parser_handles_missing_quota_frames() {
    let quota = parse_mailbox_quota(b"A0001 OK GETQUOTAROOT done\r\n", "INBOX");
    assert_eq!(quota.mailbox, "INBOX");
    assert!(quota.roots.is_empty());
    assert!(quota.resources.is_empty());
}

#[test]
fn namespace_parser_extracts_common_groups() {
    let namespace = parse_namespace(
        br##"* NAMESPACE (("" "/")) (("#user/" "/")) (("#shared/" "/")("Public." "."))
A0001 OK NAMESPACE done
"##,
    );
    assert_eq!(namespace.personal.len(), 1);
    assert_eq!(namespace.personal[0].prefix, "");
    assert_eq!(namespace.personal[0].delimiter.as_deref(), Some("/"));
    assert_eq!(namespace.other_users[0].prefix, "#user/");
    assert_eq!(namespace.shared.len(), 2);
    assert_eq!(namespace.shared[0].prefix, "#shared/");
    assert_eq!(namespace.shared[1].prefix, "Public.");
    assert_eq!(namespace.shared[1].delimiter.as_deref(), Some("."));
    assert!(namespace.raw.contains("NAMESPACE"));
}

#[test]
fn namespace_parser_handles_missing_namespace_frame() {
    let namespace = parse_namespace(b"A0001 OK NAMESPACE done\r\n");
    assert!(namespace.personal.is_empty());
    assert!(namespace.other_users.is_empty());
    assert!(namespace.shared.is_empty());
}

#[test]
fn search_query_mapping_covers_common_filters() {
    assert_eq!(parse_search_query("").build(), "ALL");
    assert_eq!(parse_search_query("UNSEEN").build(), "UNSEEN");
    assert_eq!(parse_search_query("flagged").build(), "FLAGGED");
    assert_eq!(parse_search_query("invoice").build(), "TEXT \"invoice\"");
}

#[test]
fn structured_search_request_builds_compound_query() {
    let request: SearchRequest = serde_json::from_str(
        r#"{
            "mailbox":"Archive",
            "from":"alice@example.com",
            "subject":"invoice",
            "seen":false,
            "flagged":true
        }"#,
    )
    .unwrap();
    assert_eq!(request.mailbox, "Archive");
    assert_eq!(
        search_query_from_request(&request).unwrap().build(),
        "FROM \"alice@example.com\" SUBJECT \"invoice\" UNSEEN FLAGGED"
    );
}

#[test]
fn structured_search_request_supports_dates_sizes_and_keywords() {
    let request: SearchRequest = serde_json::from_str(
        r#"{
            "mailbox":"Archive",
            "since":"2026-06-01",
            "before":"01-Jul-2026",
            "sentOn":"2026-06-30",
            "larger":1024,
            "smaller":1048576,
            "keywords":["$Important"],
            "unkeywords":["$Junk"]
        }"#,
    )
    .unwrap();
    assert_eq!(
        search_query_from_request(&request).unwrap().build(),
        "SINCE 1-Jun-2026 BEFORE 01-Jul-2026 SENTON 30-Jun-2026 LARGER 1024 SMALLER 1048576 KEYWORD $Important UNKEYWORD $Junk"
    );
}

#[test]
fn structured_search_request_rejects_invalid_dates_and_keywords() {
    let bad_date: SearchRequest = serde_json::from_str(r#"{"since":"2026-02-31"}"#).unwrap();
    assert!(matches!(
        search_query_from_request(&bad_date),
        Err(MailJniError::InvalidRequest(_))
    ));

    let bad_keyword: SearchRequest =
        serde_json::from_str(r#"{"keywords":["bad keyword"]}"#).unwrap();
    assert!(matches!(
        search_query_from_request(&bad_keyword),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn sort_request_builds_safe_imap_criteria() {
    let request: SortRequest = serde_json::from_str(
        r#"{
            "mailbox":"Archive",
            "query":"unseen",
            "criteria":["DATE","FROM"],
            "reverse":true,
            "charset":"UTF-8"
        }"#,
    )
    .unwrap();
    assert_eq!(request.search.mailbox, "Archive");
    assert_eq!(
        search_query_from_request(&request.search).unwrap().build(),
        "UNSEEN"
    );
    assert_eq!(
        sort_criteria_from_request(&request).unwrap(),
        "REVERSE DATE FROM"
    );
}

#[test]
fn sort_request_rejects_empty_criteria_and_unsafe_charset() {
    let empty_criteria: SortRequest = serde_json::from_str(r#"{"criteria":[]}"#).unwrap();
    assert!(matches!(
        sort_criteria_from_request(&empty_criteria),
        Err(MailJniError::InvalidRequest(_))
    ));

    assert!(validate_sort_charset("UTF-8").is_ok());
    assert!(validate_sort_charset("US_ASCII").is_ok());
    assert!(matches!(
        validate_sort_charset("UTF 8"),
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        validate_sort_charset("UTF-8) ALL"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn thread_request_maps_algorithms_and_validates_charset() {
    let request: ThreadRequest = serde_json::from_str(
        r#"{
            "mailbox":"Archive",
            "query":"flagged",
            "algorithm":"ORDERED_SUBJECT",
            "charset":"US-ASCII"
        }"#,
    )
    .unwrap();
    assert_eq!(request.search.mailbox, "Archive");
    assert_eq!(
        search_query_from_request(&request.search).unwrap().build(),
        "FLAGGED"
    );
    assert_eq!(
        thread_algorithm_from_request(&request).unwrap(),
        "ORDEREDSUBJECT"
    );

    let unsafe_charset: ThreadRequest = serde_json::from_str(r#"{"charset":"UTF 8"}"#).unwrap();
    assert!(matches!(
        thread_algorithm_from_request(&unsafe_charset),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn uid_set_validation_and_difference_are_stable() {
    assert!(validate_uid_set("1,2,4:6").is_ok());
    assert!(validate_uid_set("4:6").is_ok());
    assert!(validate_uid_set("8:6").is_ok());
    assert!(validate_uid_set("*").is_ok());
    assert!(validate_uid_set("10:*").is_ok());

    for bad in [
        "",
        "0",
        "1,",
        ",1",
        "1,,2",
        "1:2:3",
        "4294967296",
        "1,2 EXPUNGE",
        "1\r\nEXPUNGE",
        " 1",
        "1 ",
    ] {
        assert!(
            matches!(validate_uid_set(bad), Err(MailJniError::InvalidRequest(_))),
            "uidSet unexpectedly passed validation: {bad:?}"
        );
    }

    assert_eq!(
        expand_uid_set_values("1,2,4:6").unwrap(),
        vec![1, 2, 4, 5, 6]
    );
    assert_eq!(expand_uid_set_values("8:6").unwrap(), vec![6, 7, 8]);
    assert!(expand_uid_set_values("10:*").unwrap().is_empty());
    assert!(matches!(
        expand_uid_set_values("1:100001"),
        Err(MailJniError::InvalidRequest(_))
    ));

    assert_eq!(
        uid_set_difference("1,2,4:6", &[1, 4, 6]).unwrap(),
        vec![2, 5]
    );
    assert_eq!(uid_set_difference("8:6", &[7]).unwrap(), vec![6, 8]);
    assert!(uid_set_difference("10:*", &[10, 11]).unwrap().is_empty());
}

#[test]
fn thread_response_parser_builds_nested_tree() {
    let threads = parse_thread_response("(30)(20 10 (8 7))").unwrap();
    assert_eq!(threads.len(), 2);
    assert_eq!(threads[0].uid, 30);
    assert!(threads[0].children.is_empty());
    assert_eq!(threads[1].uid, 20);
    assert_eq!(threads[1].children[0].uid, 10);
    assert_eq!(threads[1].children[1].uid, 8);
    assert_eq!(threads[1].children[1].children[0].uid, 7);

    assert!(parse_thread_response("").unwrap().is_empty());
    assert!(matches!(
        parse_thread_response("(20 10"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn mailbox_change_event_classifies_common_idle_frames() {
    assert_eq!(
        mailbox_change_event(b"* 23 EXISTS\r\n").kind,
        MailboxChangeKind::Exists
    );
    assert_eq!(
        mailbox_change_event(b"* 3 EXPUNGE\r\n").kind,
        MailboxChangeKind::Expunge
    );
    assert_eq!(
        mailbox_change_event(b"* 12 FETCH (FLAGS (\\Seen))\r\n").kind,
        MailboxChangeKind::Fetch
    );
    assert_eq!(
        mailbox_change_event(b"* OK Still here\r\n").kind,
        MailboxChangeKind::Other
    );
}

#[test]
fn xoauth2_initial_response_matches_imap_sasl_shape() {
    let encoded = xoauth2_initial_response("me@example.com", "ya29.token").unwrap();
    let decoded = base64::prelude::BASE64_STANDARD.decode(encoded).unwrap();
    assert_eq!(
        decoded,
        b"user=me@example.com\x01auth=Bearer ya29.token\x01\x01"
    );
}

#[test]
fn flag_mapping_accepts_system_and_custom_flags() {
    assert_eq!(parse_flag("seen"), Flag::Seen);
    assert_eq!(parse_flag("\\Deleted"), Flag::Deleted);
    assert_eq!(
        parse_flag("$Important"),
        Flag::Custom("$important".to_string())
    );
}


#[test]
fn parses_atom_literal_and_nil_delimiter_mailbox_names() {
    let raw = b"* LIST (\\HasNoChildren) \".\" INBOX\r\n\
        * LIST (\\Trash) \"/\" Trash\r\n\
        * LIST () NIL \"No (delimiter)\"\r\n\
        * LIST () \"\\\\\" \"a\\\\\\\"b\"\r\n\
        * LIST () \"/\" {9}\r\nlit \"x\" y\r\n\
        * LIST () \"/\" Last\r\n";
    let parsed: Vec<_> = parse_mailbox_list(raw)
        .into_iter()
        .map(|mailbox| (mailbox.delimiter, mailbox.name))
        .collect();
    let expected = [
        (Some("."), "INBOX"),
        (Some("/"), "Trash"),
        (None, "No (delimiter)"),
        (Some("\\"), "a\\\"b"),
        (Some("/"), "lit \"x\" y"),
        (Some("/"), "Last"),
    ]
    .map(|(delimiter, name)| (delimiter.map(ToOwned::to_owned), name.to_string()));
    assert_eq!(parsed, expected);
    assert_eq!(
        special_folders(&parse_mailbox_list(raw)).trash.as_deref(),
        Some("Trash")
    );
}

#[test]
fn mailbox_status_ignores_parentheses_in_names() {
    let stats = parse_mailbox_status(
        b"* STATUS \"Work (old)\" (UIDVALIDITY 9 HIGHESTMODSEQ 7011231777)\r\n",
        "Work (old)",
    );
    assert_eq!(stats.mailbox, "Work (old)");
    assert_eq!(stats.uid_validity, Some(9));
    assert_eq!(stats.highest_mod_seq, Some(7_011_231_777));
}

#[test]
fn flags_and_search_text_cannot_inject_commands() {
    for flag in ["\\Seen", "seen", "$Important", " $Label1 "] {
        assert!(crate::mail::validate_flag(flag).is_ok(), "{flag}");
    }
    for flag in ["", "\\", "x)\r\nZ1 DELETE Archive", "a b", "a(b", "мітка"] {
        assert!(crate::mail::validate_flag(flag).is_err(), "{flag}");
    }

    let request = |field: &str, value: &str| {
        let json = serde_json::json!({ field: value }).to_string();
        let request: crate::models::SearchRequest = serde_json::from_str(&json).unwrap();
        crate::mail::search_query_from_request(&request)
    };
    for field in ["query", "from", "to", "subject", "body", "text"] {
        assert!(request(field, "a\"\r\nZ1 DELETE \"Archive").is_err());
        assert!(request(field, "a\" DELETED \"").unwrap().build().ends_with(r#""a\" DELETED \"""#));
    }
}

#[test]
fn uid_lists_are_compacted_into_ranges() {
    let compact = crate::mail::compact_uid_set;
    assert_eq!(compact(vec![9, 3, 1, 2, 3, u32::MAX]), "1:3,9,4294967295");
    assert_eq!(compact(Vec::new()), "");
}
