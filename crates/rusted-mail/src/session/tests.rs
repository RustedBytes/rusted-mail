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
    close_session(session_id).await.unwrap();
}
