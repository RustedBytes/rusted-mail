// IMAP session: discovery.\n\n#[tokio::test]
async fn test_session_list() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move { session.list("", "*").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(
            format!(
                "* LIST (\\Inbox) \"/\" \"Inbox\"\r\n* LIST () \"/\" \"Archive\"\r\n{tag} OK done\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let raw = task.await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("* LIST (\\Inbox) \"/\" \"Inbox\""));
    assert!(text.contains("* LIST () \"/\" \"Archive\""));
    assert!(!text.contains("OK done"));
}

#[tokio::test]
async fn test_session_lsub() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move { session.lsub("", "*").await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains(r#"LSUB "" "*""#));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(format!("* LSUB () \"/\" \"Subscribed\"\r\n{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let raw = task.await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("* LSUB () \"/\" \"Subscribed\""));
    assert!(!text.contains("OK done"));
}

#[tokio::test]
async fn test_session_list_failure() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move { session.list("", "*").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} NO failed\r\n").as_bytes())
        .await
        .unwrap();
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn test_session_status() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move {
        session
            .status("INBOX", &["MESSAGES", "UNSEEN", "UIDNEXT"])
            .await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains(r#"STATUS "INBOX" (MESSAGES UNSEEN UIDNEXT)"#));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(b"* STATUS \"INBOX\" (MESSAGES 12 UNSEEN 2 UIDNEXT 44)\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();

    let raw = task.await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("MESSAGES 12"));
}

#[tokio::test]
async fn test_session_get_quota_root() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        quota: true,
        ..Default::default()
    };
    let mut session = Session::<Authenticated, Tls>::new_in_state(RawClient::new(client_io), caps);
    let task = tokio::spawn(async move { session.get_quota_root("INBOX").await });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains(r#"GETQUOTAROOT "INBOX""#));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(b"* QUOTAROOT \"INBOX\" \"\"\r\n* QUOTA \"\" (STORAGE 10 512 MESSAGE 2 100)\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();

    let raw = task.await.unwrap().unwrap();
    let raw = String::from_utf8_lossy(&raw);
    assert!(raw.contains("QUOTAROOT"));
    assert!(raw.contains("STORAGE 10 512"));
}

#[tokio::test]
async fn test_session_get_quota_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    match session.get_quota("").await {
        Err(ClientError::UnsupportedCapability("QUOTA")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_namespace() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        namespace: true,
        ..Default::default()
    };
    let mut session = Session::<Authenticated, Tls>::new_in_state(RawClient::new(client_io), caps);
    let task = tokio::spawn(async move { session.namespace().await });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("NAMESPACE"));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(b"* NAMESPACE ((\"\" \"/\")) ((\"#shared/\" \"/\")) NIL\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();

    let raw = task.await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("#shared/"));
}

#[tokio::test]
async fn test_session_namespace_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    match session.namespace().await {
        Err(ClientError::UnsupportedCapability("NAMESPACE")) => {}
        _ => panic!("unexpected variant"),
    }
}

