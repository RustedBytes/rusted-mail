use super::*;
use crate::internal_imap::client::{Flag, SearchKey, SearchQuery, StoreAction, Tls};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

async fn read_cmd_tag(server: &mut tokio::io::DuplexStream) -> String {
    let mut buf = [0u8; 1024];
    let n = server.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n])
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

async fn read_command(server: &mut tokio::io::DuplexStream) -> String {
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

fn unauth_session(client_io: tokio::io::DuplexStream) -> Session<Unauthenticated, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Unauthenticated, Tls>::new_in_state(raw, Capabilities::default())
}

fn unauth_session_with_caps(
    client_io: tokio::io::DuplexStream,
    caps: Capabilities,
) -> Session<Unauthenticated, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Unauthenticated, Tls>::new_in_state(raw, caps)
}

fn auth_session(client_io: tokio::io::DuplexStream) -> Session<Authenticated, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Authenticated, Tls>::new_in_state(raw, Capabilities::default())
}

fn auth_session_with_caps(
    client_io: tokio::io::DuplexStream,
    caps: Capabilities,
) -> Session<Authenticated, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Authenticated, Tls>::new_in_state(raw, caps)
}

fn selected_session(client_io: tokio::io::DuplexStream) -> Session<Selected, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Selected, Tls>::new_in_state(raw, Capabilities::default())
}

fn selected_session_with_caps(
    client_io: tokio::io::DuplexStream,
    caps: Capabilities,
) -> Session<Selected, Tls> {
    let raw = RawClient::new(client_io);
    Session::<Selected, Tls>::new_in_state(raw, caps)
}

include!("tests/authentication.rs");
include!("tests/mailbox.rs");
include!("tests/search.rs");
include!("tests/mutation.rs");
include!("tests/discovery.rs");
include!("tests/messages.rs");
