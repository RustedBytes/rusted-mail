//! Offline replay tests against a scripted IMAP server.

// The process-global runtime guard must span each async integration scenario.
#![allow(clippy::await_holding_lock)]

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

use super::super::{
    AccountConfig, Credential, ImapState, MailSession, NEXT_SESSION_ID, ServerConfig, Session,
    TlsMode, discard_session, imap_rs, next_random_positive_id, set_runtime_config,
};
use super::*;

const ACCOUNT: &str = "me@example.com";

struct Server {
    mod_seq: AtomicU64,
    stores: AtomicU64,
    /// Close the connection instead of answering the first `UID STORE`.
    drop_on_store: bool,
}

async fn serve(io: DuplexStream, server: Arc<Server>) {
    let mut io = BufReader::new(io);
    let mut line = String::new();
    while io.read_line(&mut line).await.unwrap_or(0) > 0 {
        let tag = line.split_whitespace().next().unwrap().to_string();
        if line.contains("UID STORE") {
            server.stores.fetch_add(1, Ordering::SeqCst);
            if server.drop_on_store {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            server.mod_seq.fetch_add(1, Ordering::SeqCst);
        } else if line.contains("STATUS") {
            let status = format!(
                "* STATUS \"INBOX\" (UIDVALIDITY 99 HIGHESTMODSEQ {})\r\n",
                server.mod_seq.load(Ordering::SeqCst)
            );
            io.write_all(status.as_bytes()).await.unwrap();
        }
        io.write_all(format!("{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
    }
}

fn open_mock_session(drop_on_store: bool) -> (i64, Arc<Server>) {
    let server = Arc::new(Server {
        mod_seq: AtomicU64::new(777),
        stores: AtomicU64::new(0),
        drop_on_store,
    });
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    tokio::spawn(serve(server_io, Arc::clone(&server)));
    let capabilities = imap_rs::client::Capabilities {
        imap4rev1: true,
        unselect: true,
        condstore: true,
        ..Default::default()
    };
    let session = MailSession {
        account: AccountConfig {
            email: ACCOUNT.to_string(),
            username: ACCOUNT.to_string(),
            credential: Credential::Password {
                secret: "secret".to_string(),
            },
            imap: ServerConfig {
                host: "imap.invalid".to_string(),
                port: 993,
                tls: TlsMode::Tls,
                timeout_ms: 1_000,
            },
            smtp: None,
        },
        imap: ImapState::Authenticated(Session::new_in_state(
            imap_rs::client::RawClient::new(client_io),
            capabilities,
        )),
        qresync_enabled: false,
    };
    let sessions = || {
        SESSIONS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let id = next_random_positive_id(&NEXT_SESSION_ID, |id| sessions().contains_key(&id));
    sessions().insert(id, Arc::new(Mutex::new(session)));
    (id, server)
}

async fn configure_store(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "rusted-mail-replay-{name}-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    set_runtime_config(json!({ "localStorePath": path }).to_string())
        .await
        .unwrap();
    path
}

async fn reset_store(path: std::path::PathBuf) {
    set_runtime_config("{}".to_string()).await.unwrap();
    let _ = std::fs::remove_file(path);
}

async fn enqueue_mark_read(uid: u32, base_mod_seq: Option<u64>) {
    offline_enqueue_operation(
        json!({
            "accountId": ACCOUNT,
            "kind": "MARK_READ",
            "mailbox": "INBOX",
            "uidSet": uid.to_string(),
            "enabled": true,
            "baseModSeq": base_mod_seq
        })
        .to_string(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn overlapping_replays_perform_each_operation_once() {
    let _guard = crate::test_support::global_state_test_guard();
    let path = configure_store("overlap").await;
    let (session_id, server) = open_mock_session(false);
    enqueue_mark_read(1, None).await;

    let (first, second) = tokio::join!(
        offline_replay_queue(session_id, ACCOUNT.to_string(), 10),
        offline_replay_queue(session_id, ACCOUNT.to_string(), 10),
    );

    assert_eq!(first.unwrap().applied + second.unwrap().applied, 1);
    assert_eq!(server.stores.load(Ordering::SeqCst), 1);
    discard_session(session_id);
    reset_store(path).await;
}

#[tokio::test]
async fn replaying_own_operations_does_not_conflict_with_later_ones() {
    let _guard = crate::test_support::global_state_test_guard();
    let path = configure_store("mod-seq").await;
    let (session_id, server) = open_mock_session(false);
    for uid in 1..=3 {
        enqueue_mark_read(uid, Some(777)).await;
    }

    // Splitting the queue checks that the refreshed base is also persisted.
    let first = offline_replay_queue(session_id, ACCOUNT.to_string(), 2)
        .await
        .unwrap();
    assert_eq!((first.applied, first.remaining_pending), (2, 1));
    let second = offline_replay_queue(session_id, ACCOUNT.to_string(), 2)
        .await
        .unwrap();
    assert_eq!((second.applied, second.conflicted), (1, 0));

    // A change made by someone else is still a conflict.
    enqueue_mark_read(4, Some(780)).await;
    server.mod_seq.store(900, Ordering::SeqCst);
    let third = offline_replay_queue(session_id, ACCOUNT.to_string(), 2)
        .await
        .unwrap();
    assert_eq!((third.applied, third.conflicted), (0, 1));
    discard_session(session_id);
    reset_store(path).await;
}

#[tokio::test]
async fn lost_connection_stops_replay_and_keeps_operations_pending() {
    let _guard = crate::test_support::global_state_test_guard();
    let path = configure_store("network").await;
    let (session_id, _server) = open_mock_session(true);
    enqueue_mark_read(1, None).await;
    enqueue_mark_read(2, None).await;

    let result = offline_replay_queue(session_id, ACCOUNT.to_string(), 10)
        .await
        .unwrap();
    assert_eq!((result.attempted, result.failed), (1, 0));
    assert_eq!(result.remaining_pending, 2);

    discard_session(session_id);
    let result = offline_replay_queue(session_id, ACCOUNT.to_string(), 10)
        .await
        .unwrap();
    assert_eq!((result.attempted, result.remaining_pending), (1, 2));

    let operations = offline_list_operations(ACCOUNT.to_string(), None)
        .await
        .unwrap();
    assert_eq!(operations[0].status, OfflineOperationStatus::Pending);
    assert_eq!(operations[0].attempts, 2);
    assert!(operations[0].last_error.is_some());
    assert_eq!(operations[1].attempts, 0);
    reset_store(path).await;
}

#[test]
fn ambiguous_send_failure_is_never_retried() {
    let network = || MailJniError::Network("SMTP send timed out".to_string());
    assert!(matches!(
        ReplayFailure::from_execution(OfflineOperationKind::Send, true, network()),
        ReplayFailure::Terminal { stop: true, .. }
    ));
    assert!(matches!(
        ReplayFailure::from_execution(OfflineOperationKind::Send, true, MailJniError::Cancelled),
        ReplayFailure::Terminal { stop: true, .. }
    ));
    assert!(matches!(
        ReplayFailure::from_execution(OfflineOperationKind::Send, false, MailJniError::NotFound),
        ReplayFailure::Retryable(_)
    ));
    // Nothing was sent if the pre-send conflict check lost the connection.
    assert!(matches!(
        ReplayFailure::before_execution(network()),
        ReplayFailure::Retryable(_)
    ));
}

#[test]
fn missing_drafts_mailbox_does_not_block_the_queue() {
    assert!(matches!(
        ReplayFailure::from_execution(
            OfflineOperationKind::SaveDraft,
            true,
            MailJniError::NotFound
        ),
        ReplayFailure::Terminal { stop: false, .. }
    ));
    assert!(matches!(
        ReplayFailure::from_execution(
            OfflineOperationKind::SaveDraft,
            false,
            MailJniError::NotFound
        ),
        ReplayFailure::Retryable(_)
    ));
}
