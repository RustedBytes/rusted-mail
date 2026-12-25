//! Tests for session orchestration and IMAP synchronization.

// The process-global runtime guard must span each async integration scenario.
#![allow(clippy::await_holding_lock)]

use super::*;
use crate::models::default_timeout_ms;
use imap_rs::client::RawClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

async fn read_imap_command(server: &mut DuplexStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = server.read(&mut byte).await.unwrap();
        assert_ne!(read, 0, "client closed before sending command");
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n") {
            return String::from_utf8(bytes).unwrap();
        }
    }
}

fn imap_tag(command: &str) -> String {
    command.split_whitespace().next().unwrap().to_string()
}

#[test]
fn account_config_validation_rejects_unsafe_values() {
    let mut account = test_account();
    assert!(validate_account_config(&account).is_ok());

    account.email = " ".to_string();
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.username = "me@example.com\r\nX: y".to_string();
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.credential = Credential::Password {
        secret: String::new(),
    };
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.imap.host = "imap.example.com/path".to_string();
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.imap.port = 0;
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.smtp = Some(ServerConfig {
        host: "smtp.example.com".to_string(),
        port: 587,
        tls: TlsMode::StartTls,
        timeout_ms: 0,
    });
    assert!(matches!(
        validate_account_config(&account),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn account_runtime_policy_rejects_private_targets_and_non_default_ports() {
    let config = RuntimeConfig::default();
    let mut account = test_account();

    account.imap.host = "127.0.0.1".to_string();
    assert!(matches!(
        validate_account_network_targets(&account, &config).await,
        Err(MailJniError::InvalidRequest(_))
    ));

    account = test_account();
    account.imap.port = 2525;
    assert!(matches!(
        validate_account_runtime_policy(&account, &config),
        Err(MailJniError::InvalidRequest(_))
    ));

    let mut custom_ports = RuntimeConfig::default();
    custom_ports.network.allowed_ports = vec![2525];
    assert!(validate_account_runtime_policy(&account, &custom_ports).is_ok());

    let mut private_allowed = RuntimeConfig::default();
    private_allowed.network.allow_private_network_targets = Some(true);
    account.imap.host = "127.0.0.1".to_string();
    assert!(
        validate_account_network_targets(&account, &private_allowed)
            .await
            .is_ok()
    );
}

async fn write_tagged_ok(server: &mut DuplexStream, tag: &str, response_code: Option<&str>) {
    let response = match response_code {
        Some(code) => format!("{tag} OK {code} completed\r\n"),
        None => format!("{tag} OK completed\r\n"),
    };
    server.write_all(response.as_bytes()).await.unwrap();
}

fn test_account() -> AccountConfig {
    AccountConfig {
        email: "me@example.com".to_string(),
        username: "me@example.com".to_string(),
        credential: Credential::Password {
            secret: "secret".to_string(),
        },
        imap: ServerConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls: TlsMode::Tls,
            timeout_ms: default_timeout_ms(),
        },
        smtp: None,
    }
}

async fn authenticated_mail_session(capability_atoms: &str) -> (MailSession, DuplexStream) {
    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
    let unauth = Session::<Unauthenticated, Tls>::new(
        RawClient::new(client_io),
        ImapCapabilitiesBackend::default(),
    );
    let client = tokio::spawn(async move {
        unauth
            .authenticate_plain("me@example.com", &Password::new("secret"))
            .await
            .unwrap()
    });

    let command = read_imap_command(&mut server_io).await;
    let tag = imap_tag(&command);
    server_io.write_all(b"+ \r\n").await.unwrap();
    let _payload = read_imap_command(&mut server_io).await;
    write_tagged_ok(
        &mut server_io,
        &tag,
        Some(&format!("[CAPABILITY {capability_atoms}]")),
    )
    .await;

    let auth = client.await.unwrap();
    (
        MailSession {
            account: test_account(),
            imap: ImapState::Authenticated(auth),
            qresync_enabled: false,
        },
        server_io,
    )
}

type ImapCapabilitiesBackend = imap_rs::client::Capabilities;

#[test]
fn qresync_frame_parser_extracts_changed_vanished_and_highest_modseq() {
    let parsed = parse_qresync_frames(&[
        b"* VANISHED (EARLIER) 2:3,7\r\n".to_vec(),
        b"* 4 FETCH (UID 10 MODSEQ (888))\r\n".to_vec(),
        b"A0001 OK [HIGHESTMODSEQ 901] done\r\n".to_vec(),
    ]);

    assert_eq!(parsed.vanished_uids, vec![2, 3, 7]);
    assert_eq!(parsed.fetched_uids, vec![10]);
    assert_eq!(parsed.highest_mod_seq, Some(901));
}

#[test]
fn qresync_fetch_classification_splits_new_and_changed_uids() {
    let (new_uids, changed_uids) = classify_qresync_fetch_uids(&[10, 12, 15], Some(12));

    assert_eq!(new_uids, vec![15]);
    assert_eq!(changed_uids, vec![10, 12]);
}

#[tokio::test]
async fn sync_mailbox_uses_qresync_when_incremental_state_is_available() {
    let (mut session, mut server_io) =
        authenticated_mail_session("IMAP4rev1 ENABLE QRESYNC CONDSTORE").await;
    let request = SyncRequest {
        mailbox: "INBOX".to_string(),
        known_uid_validity: Some(99),
        last_uid: Some(12),
        last_mod_seq: Some(777),
        known_uid_set: "1:12".to_string(),
    };

    let client = tokio::spawn(async move {
        sync_mailbox_locked(&mut session, &request, true)
            .await
            .unwrap()
    });

    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains(r#"STATUS "INBOX" (UIDNEXT UIDVALIDITY HIGHESTMODSEQ)"#));
    let tag = imap_tag(&command);
    server_io
        .write_all(b"* STATUS \"INBOX\" (UIDNEXT 13 UIDVALIDITY 99 HIGHESTMODSEQ 900)\r\n")
        .await
        .unwrap();
    write_tagged_ok(&mut server_io, &tag, None).await;

    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains("ENABLE QRESYNC"), "{command}");
    let tag = imap_tag(&command);
    write_tagged_ok(&mut server_io, &tag, None).await;

    let command = read_imap_command(&mut server_io).await;
    assert!(
        command.contains(r#"EXAMINE "INBOX" (QRESYNC (99 777 1:12))"#),
        "{command}"
    );
    let tag = imap_tag(&command);
    server_io
        .write_all(b"* VANISHED (EARLIER) 3:4\r\n")
        .await
        .unwrap();
    server_io
        .write_all(b"* 5 FETCH (UID 10 MODSEQ (888))\r\n")
        .await
        .unwrap();
    server_io
        .write_all(b"* 6 FETCH (UID 12 MODSEQ (889))\r\n")
        .await
        .unwrap();
    server_io
        .write_all(b"* 7 FETCH (UID 15 MODSEQ (890))\r\n")
        .await
        .unwrap();
    write_tagged_ok(&mut server_io, &tag, Some("[HIGHESTMODSEQ 901]")).await;

    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains("UID SEARCH UID 13:*"), "{command}");
    let tag = imap_tag(&command);
    server_io.write_all(b"* SEARCH 13 15\r\n").await.unwrap();
    write_tagged_ok(&mut server_io, &tag, None).await;

    let SyncMailboxAttempt::Complete(sync) = client.await.unwrap() else {
        panic!("expected completed sync");
    };
    assert_eq!(sync.uid_validity, Some(99));
    assert_eq!(sync.uid_next, Some(13));
    assert_eq!(sync.highest_mod_seq, Some(901));
    assert_eq!(sync.new_uids, vec![13, 15]);
    assert_eq!(sync.changed_uids, vec![10, 12]);
    assert_eq!(sync.vanished_uids, vec![3, 4]);
    assert!(!sync.requires_full_resync);
}

#[tokio::test]
async fn sync_mailbox_reports_qresync_rejection_for_legacy_retry() {
    let (mut session, mut server_io) =
        authenticated_mail_session("IMAP4rev1 ENABLE QRESYNC CONDSTORE").await;
    let request = SyncRequest {
        mailbox: "INBOX".to_string(),
        known_uid_validity: Some(99),
        last_uid: Some(12),
        last_mod_seq: Some(777),
        known_uid_set: "1:12".to_string(),
    };

    let client = tokio::spawn(async move {
        sync_mailbox_locked(&mut session, &request, true)
            .await
            .unwrap()
    });

    let command = read_imap_command(&mut server_io).await;
    let tag = imap_tag(&command);
    server_io
        .write_all(b"* STATUS \"INBOX\" (UIDNEXT 13 UIDVALIDITY 99 HIGHESTMODSEQ 900)\r\n")
        .await
        .unwrap();
    write_tagged_ok(&mut server_io, &tag, None).await;

    let command = read_imap_command(&mut server_io).await;
    let tag = imap_tag(&command);
    write_tagged_ok(&mut server_io, &tag, None).await;

    let command = read_imap_command(&mut server_io).await;
    let tag = imap_tag(&command);
    server_io
        .write_all(format!("{tag} NO QRESYNC rejected\r\n").as_bytes())
        .await
        .unwrap();

    assert!(matches!(
        client.await.unwrap(),
        SyncMailboxAttempt::RetryLegacyAfterReconnect
    ));
}

#[tokio::test]
async fn fetch_body_size_guard_rejects_before_body_fetch() {
    let (mut session, mut server_io) = authenticated_mail_session("IMAP4rev1").await;
    let mut config = RuntimeConfig::default();
    config.limits.max_message_bytes = Some(8);

    let client = tokio::spawn(async move {
        ensure_fetch_body_size_allowed_locked(7, &mut session, 42, "INBOX", &config).await
    });

    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains(r#"EXAMINE "INBOX""#), "{command}");
    let tag = imap_tag(&command);
    write_tagged_ok(&mut server_io, &tag, Some("[READ-ONLY]")).await;

    let command = read_imap_command(&mut server_io).await;
    assert!(
        command.contains("UID FETCH 42 (UID RFC822.SIZE)"),
        "{command}"
    );
    let tag = imap_tag(&command);
    server_io
        .write_all(b"* 1 FETCH (UID 42 RFC822.SIZE 12)\r\n")
        .await
        .unwrap();
    write_tagged_ok(&mut server_io, &tag, None).await;

    let error = client.await.unwrap().unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxMessageBytes"));
}

#[test]
fn body_fetch_items_parenthesize_multiple_attributes() {
    assert_eq!(body_fetch_items(false), "(UID BODY.PEEK[])");
    assert_eq!(body_fetch_items(true), "(UID BODY[])");
}

#[test]
fn attachment_root_is_ignored_without_path_backed_attachments() {
    let request: SendRequest = serde_json::from_value(json!({
        "to": ["to@example.com"],
        "subject": "Hello",
        "text": "Body"
    }))
    .unwrap();
    let mut config = RuntimeConfig::default();
    config.sending.attachment_root = Some(
        std::env::temp_dir()
            .join("rusted-mail-nonexistent-attachment-root")
            .to_string_lossy()
            .into_owned(),
    );

    assert!(prepare_send_request_runtime_policy(request, &config).is_ok());
}

#[tokio::test]
async fn mailbox_stats_omits_highestmodseq_without_condstore() {
    let _guard = crate::test_support::global_state_test_guard();
    let account = AccountConfig {
        email: "me@example.com".to_string(),
        username: "me@example.com".to_string(),
        credential: Credential::Password {
            secret: "secret".to_string(),
        },
        imap: ServerConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls: TlsMode::Tls,
            timeout_ms: default_timeout_ms(),
        },
        smtp: None,
    };
    let session_id = next_random_positive_id(&NEXT_SESSION_ID, |id| {
        SESSIONS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&id)
    });
    let (mut session, mut server_io) = authenticated_mail_session("IMAP4rev1").await;
    session.account = account;
    SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(session_id, Arc::new(Mutex::new(session)));

    let client = tokio::spawn(async move { mailbox_stats(session_id, "INBOX".to_string()).await });

    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains(r#"STATUS "INBOX""#), "{command}");
    assert!(!command.contains("HIGHESTMODSEQ"), "{command}");
    let tag = imap_tag(&command);
    server_io
        .write_all(
            b"* STATUS \"INBOX\" (MESSAGES 2 RECENT 0 UIDNEXT 3 UIDVALIDITY 99 UNSEEN 1)\r\n",
        )
        .await
        .unwrap();
    write_tagged_ok(&mut server_io, &tag, None).await;

    let stats = client.await.unwrap().unwrap();
    assert_eq!(stats.messages, Some(2));
    assert_eq!(stats.highest_mod_seq, None);
    // Answer LOGOUT, otherwise closing waits for the full command timeout.
    let close = tokio::spawn(close_session(session_id));
    let command = read_imap_command(&mut server_io).await;
    assert!(command.contains("LOGOUT"), "{command}");
    write_tagged_ok(&mut server_io, &imap_tag(&command), None).await;
    close.await.unwrap().unwrap();
}

/// Answer the next command with `untagged` lines and a tagged `status`.
async fn respond(server: &mut DuplexStream, expected: &str, untagged: &str, status: &str) {
    let command = read_imap_command(server).await;
    let tag = imap_tag(&command);
    assert_eq!(command.trim_end(), format!("{tag} {expected}"));
    let reply = format!("{untagged}{tag} {status}\r\n");
    server.write_all(reply.as_bytes()).await.unwrap();
}

fn register_session(session: MailSession) -> i64 {
    let session_id = next_random_positive_id(&NEXT_SESSION_ID, |id| {
        SESSIONS.read().unwrap().contains_key(&id)
    });
    SESSIONS
        .write()
        .unwrap()
        .insert(session_id, Arc::new(Mutex::new(session)));
    session_id
}

#[tokio::test]
async fn refused_select_keeps_session_usable() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1").await;
    let client = async {
        select_mailbox_locked(&mut session, "INBOX", true)
            .await
            .unwrap();
        let error = select_mailbox_locked(&mut session, "Gone", true)
            .await
            .unwrap_err();
        assert!(matches!(error, MailJniError::Server(_)), "{error}");
        assert!(matches!(session.imap, ImapState::Authenticated(_)));
        select_mailbox_locked(&mut session, "INBOX", false)
            .await
            .unwrap();
    };
    let server = async {
        // No UNSELECT between mailboxes: SELECT and EXAMINE imply it.
        respond(&mut server, "EXAMINE \"INBOX\"", "", "OK done").await;
        respond(&mut server, "EXAMINE \"Gone\"", "", "NO no such mailbox").await;
        respond(&mut server, "SELECT \"INBOX\"", "", "OK done").await;
    };
    tokio::join!(client, server);
}

#[tokio::test]
async fn leaving_mailbox_without_unselect_does_not_expunge() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1").await;
    let client = async {
        select_mailbox_locked(&mut session, "INBOX", false)
            .await
            .unwrap();
        ensure_authenticated(&mut session).await.unwrap();
        assert!(matches!(session.imap, ImapState::Authenticated(_)));
    };
    let server = async {
        respond(&mut server, "SELECT \"INBOX\"", "", "OK done").await;
        respond(&mut server, "EXAMINE \"INBOX\"", "", "OK done").await;
        respond(&mut server, "CLOSE", "", "OK done").await;
    };
    tokio::join!(client, server);
}

fn incremental_request() -> SyncRequest {
    SyncRequest {
        mailbox: "INBOX".to_string(),
        known_uid_validity: Some(99),
        last_uid: Some(12),
        last_mod_seq: Some(7_011_231_000),
        known_uid_set: String::new(),
    }
}

#[tokio::test]
async fn condstore_sync_reports_changes_and_no_phantom_new_message() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1 CONDSTORE").await;
    let request = incremental_request();
    let server = async {
        respond(
            &mut server,
            "STATUS \"INBOX\" (UIDNEXT UIDVALIDITY HIGHESTMODSEQ)",
            "* STATUS INBOX (UIDNEXT 13 UIDVALIDITY 99 HIGHESTMODSEQ 7011231777)\r\n",
            "OK done",
        )
        .await;
        respond(&mut server, "EXAMINE \"INBOX\"", "", "OK done").await;
        respond(
            &mut server,
            "UID SEARCH UID 13:*",
            "* SEARCH 12\r\n",
            "OK done",
        )
        .await;
        respond(
            &mut server,
            "UID SEARCH MODSEQ 7011231000",
            "* SEARCH 2 5 (MODSEQ 7011231777)\r\n",
            "OK done",
        )
        .await;
    };
    let (result, ()) = tokio::join!(sync_mailbox_locked(&mut session, &request, true), server);
    let SyncMailboxAttempt::Complete(sync) = result.unwrap() else {
        panic!("expected completed sync");
    };
    assert_eq!(sync.highest_mod_seq, Some(7_011_231_777));
    assert_eq!(sync.uid_validity, Some(99));
    assert_eq!(sync.changed_uids, [2, 5]);
    assert!(sync.new_uids.is_empty(), "{:?}", sync.new_uids);
}

#[tokio::test]
async fn sync_detects_changed_and_missing_uid_validity() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1 CONDSTORE").await;
    let request = incremental_request();
    let expected = "STATUS \"INBOX\" (UIDNEXT UIDVALIDITY HIGHESTMODSEQ)";
    let status = "* STATUS INBOX (UIDNEXT 1 UIDVALIDITY 100 HIGHESTMODSEQ 7011231777)\r\n";
    let (result, ()) = tokio::join!(
        sync_mailbox_locked(&mut session, &request, true),
        respond(&mut server, expected, status, "OK done")
    );
    assert!(matches!(
        result.unwrap(),
        SyncMailboxAttempt::Complete(SyncResult {
            requires_full_resync: true,
            ..
        })
    ));

    let (result, ()) = tokio::join!(
        sync_mailbox_locked(&mut session, &request, true),
        respond(&mut server, expected, "", "OK done")
    );
    assert!(matches!(result, Err(MailJniError::Server(_))));
}

#[test]
fn oversized_vanished_response_is_not_expanded() {
    let parsed = parse_qresync_frames(&[b"* VANISHED (EARLIER) 1:4294967295\r\n".to_vec()]);
    assert!(parsed.vanished_overflow);

    let parsed = parse_qresync_frames(&[b"* VANISHED (EARLIER) 3:1,7\r\n".to_vec()]);
    assert!(!parsed.vanished_overflow);
    assert_eq!(parsed.vanished_uids, [1, 2, 3, 7]);
}

#[tokio::test]
async fn move_without_move_extension_expunges_only_with_uidplus() {
    for uidplus in [true, false] {
        let capabilities = if uidplus {
            "IMAP4rev1 UIDPLUS"
        } else {
            "IMAP4rev1"
        };
        let (session, mut server) = authenticated_mail_session(capabilities).await;
        let session_id = register_session(session);
        let request = json!({ "mailbox": "INBOX", "uidSet": "5:*" }).to_string();
        let server = async {
            respond(&mut server, "SELECT \"INBOX\"", "", "OK done").await;
            respond(
                &mut server,
                "UID SEARCH UID 5:*",
                "* SEARCH 5 6 9\r\n",
                "OK done",
            )
            .await;
            respond(&mut server, "UID COPY 5:6,9 \"Archive\"", "", "OK done").await;
            respond(
                &mut server,
                "UID STORE 5:6,9 +FLAGS (\\Deleted)",
                "",
                "OK done",
            )
            .await;
            if uidplus {
                respond(&mut server, "UID EXPUNGE 5:6,9", "", "OK done").await;
            }
        };
        let (result, ()) = tokio::join!(
            move_messages(session_id, request, "Archive".to_string()),
            server
        );
        result.unwrap();
        discard_session(session_id);
    }
}

#[tokio::test]
async fn idle_is_renewed_and_its_continuation_is_not_an_event() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1 IDLE").await;
    let (result, ()) = tokio::join!(
        select_mailbox_locked(&mut session, "INBOX", true),
        respond(&mut server, "EXAMINE \"INBOX\"", "", "OK done")
    );
    result.unwrap();
    let selected = selected_mut(&mut session).unwrap();

    let server = async {
        for event in ["", "* 3 EXISTS\r\n"] {
            let command = read_imap_command(&mut server).await;
            let tag = imap_tag(&command);
            assert!(command.contains("IDLE"), "{command}");
            let reply = format!("+ idling\r\n{event}");
            server.write_all(reply.as_bytes()).await.unwrap();
            assert_eq!(read_imap_command(&mut server).await, "DONE\r\n");
            write_tagged_ok(&mut server, &tag, None).await;
        }
    };
    let (result, ()) = tokio::join!(
        search::collect_mailbox_changes(selected, 60_000, 1, Duration::from_millis(50)),
        server
    );
    let (changes, timed_out) = result.unwrap();
    assert!(!timed_out);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].raw, "* 3 EXISTS");
}

#[tokio::test]
async fn cancelled_idle_wait_leaves_the_idle_state() {
    let (mut session, mut server) = authenticated_mail_session("IMAP4rev1 IDLE").await;
    let (result, ()) = tokio::join!(
        select_mailbox_locked(&mut session, "INBOX", true),
        respond(&mut server, "EXAMINE \"INBOX\"", "", "OK done")
    );
    result.unwrap();

    let selected = selected_mut(&mut session).unwrap();
    let idle_tag = tokio::select! {
        _ = search::collect_mailbox_changes(selected, 60_000, 1, Duration::from_secs(60)) => {
            panic!("IDLE wait must not complete")
        }
        tag = async {
            let tag = imap_tag(&read_imap_command(&mut server).await);
            server.write_all(b"+ idling\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            tag
        } => tag,
    };
    assert!(!session.imap.needs_reconnect());
    assert_eq!(read_imap_command(&mut server).await, "DONE\r\n");
    write_tagged_ok(&mut server, &idle_tag, None).await;

    let (result, ()) = tokio::join!(
        select_mailbox_locked(&mut session, "Archive", true),
        respond(&mut server, "EXAMINE \"Archive\"", "", "OK done")
    );
    result.unwrap();
}

/// A TLS server that accepts AUTHENTICATE PLAIN and answers STATUS.
async fn serve_imap_connection(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut stream = tokio::io::BufReader::new(acceptor.accept(tcp).await.unwrap());
    let caps = "[CAPABILITY IMAP4rev1 AUTH=PLAIN]";
    let greeting = format!("* OK {caps} ready\r\n");
    stream.write_all(greeting.as_bytes()).await.unwrap();
    let mut line = String::new();
    loop {
        line.clear();
        let read = tokio::io::AsyncBufReadExt::read_line(&mut stream, &mut line).await;
        if read.unwrap_or(0) == 0 {
            return;
        }
        let tag = imap_tag(&line);
        let reply = if line.contains("AUTHENTICATE") {
            stream.write_all(b"+ \r\n").await.unwrap();
            let mut payload = String::new();
            tokio::io::AsyncBufReadExt::read_line(&mut stream, &mut payload)
                .await
                .unwrap();
            format!("{tag} OK {caps} welcome\r\n")
        } else if line.contains("STATUS") {
            format!("* STATUS INBOX (MESSAGES 3)\r\n{tag} OK done\r\n")
        } else {
            format!("{tag} OK done\r\n")
        };
        stream.write_all(reply.as_bytes()).await.unwrap();
    }
}

#[tokio::test]
async fn disconnected_session_reconnects_on_next_operation() {
    let _guard = crate::test_support::global_state_test_guard();
    let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let provider = Arc::new(crate::internal_imap::tls::ring_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve_imap_connection(listener, Arc::new(tls).into()));

    let mut config = RuntimeConfig::default();
    config.network.allow_private_network_targets = Some(true);
    config.security.custom_trust_anchor_der_base64 =
        vec![base64::engine::general_purpose::STANDARD.encode(certificate.cert.der())];
    let previous = std::mem::replace(&mut *runtime_config().lock().await, config);

    let mut account = test_account();
    account.imap.host = "127.0.0.1".to_string();
    account.imap.port = port;
    let session_id = register_session(MailSession {
        account,
        imap: ImapState::Disconnected,
        qresync_enabled: true,
    });
    let stats = mailbox_stats(session_id, "INBOX".to_string()).await;
    let closed = close_session(session_id).await;
    *runtime_config().lock().await = previous;

    assert_eq!(stats.unwrap().messages, Some(3));
    closed.unwrap();
    server.await.unwrap();
}
