// IMAP session: mutation.\n\n#[tokio::test]
async fn test_session_store_and_uid_store() {
    for (kind, expected_prefix) in [("STORE", "STORE"), ("UID STORE", "UID STORE")] {
        let (client_io, mut server_io) = duplex(1024);
        let mut session = selected_session(client_io);
        let task = tokio::spawn(async move {
            if kind == "STORE" {
                session.store("1", StoreAction::Add, &[Flag::Seen]).await
            } else {
                session
                    .uid_store("1", StoreAction::Add, &[Flag::Seen])
                    .await
            }
        });
        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains(expected_prefix));
        let tag = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        server_io
            .write_all(format!("{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
        let _ = task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn test_session_expunge() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.expunge().await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_uid_expunge_supported() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        uidplus: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move { session.uid_expunge("10,11").await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("UID EXPUNGE 10,11"), "{cmd}");
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_uid_expunge_requires_uidplus() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    match session.uid_expunge("10").await {
        Err(ClientError::UnsupportedCapability("UIDPLUS")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_move_unsupported() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    match session.move_messages("1", "Archive").await {
        Err(ClientError::UnsupportedCapability("MOVE")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_move_supported() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        move_ext: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move { session.move_messages("1", "Archive").await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains(r#"MOVE 1 "Archive""#));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

