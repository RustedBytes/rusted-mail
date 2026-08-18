// IMAP session: mailbox.\n\n#[tokio::test]
async fn test_session_select() {
    let (client_io, mut server_io) = duplex(1024);
    let session = auth_session(client_io);
    let task = tokio::spawn(async move { session.select("INBOX").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK SELECT completed\r\n").as_bytes())
        .await
        .unwrap();
    let _selected = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_examine() {
    let (client_io, mut server_io) = duplex(1024);
    let session = auth_session(client_io);
    let task = tokio::spawn(async move { session.examine("INBOX").await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("EXAMINE \"INBOX\""));
    let tag = cmd.split_whitespace().next().unwrap();
    server_io
        .write_all(format!("{tag} OK EXAMINE completed\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_select_failure() {
    let (client_io, mut server_io) = duplex(1024);
    let session = auth_session(client_io);
    let task = tokio::spawn(async move { session.select("BadBox").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} NO no such mailbox\r\n").as_bytes())
        .await
        .unwrap();
    assert!(matches!(
        task.await.unwrap(),
        Err(ClientError::CommandFailed(_))
    ));
}

#[tokio::test]
async fn test_session_logout() {
    let (client_io, mut server_io) = duplex(1024);
    let session = auth_session(client_io);
    let task = tokio::spawn(async move { session.logout().await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io.write_all(b"* BYE goodbye\r\n").await.unwrap();
    server_io
        .write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
        .await
        .unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_noop() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move {
        let r = session.noop().await;
        (session, r)
    });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK NOOP done\r\n").as_bytes())
        .await
        .unwrap();
    let (_session, r) = task.await.unwrap();
    r.unwrap();
}

#[tokio::test]
async fn test_session_close() {
    let (client_io, mut server_io) = duplex(1024);
    let session = selected_session(client_io);
    let task = tokio::spawn(async move { session.close_mailbox().await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK CLOSE done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_unselect_unsupported() {
    let (client_io, _server_io) = duplex(1024);
    let session = selected_session(client_io);
    // Default Capabilities has unselect=false.
    match session.unselect().await {
        Err(ClientError::UnsupportedCapability("UNSELECT")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_unselect_supported() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        unselect: true,
        ..Default::default()
    };
    let session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move { session.unselect().await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK UNSELECT done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_check() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move {
        let r = session.check().await;
        (session, r)
    });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK CHECK done\r\n").as_bytes())
        .await
        .unwrap();
    let (_, r) = task.await.unwrap();
    r.unwrap();
}

#[tokio::test]
async fn test_session_idle_unsupported() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    match session.idle().await {
        Err(ClientError::UnsupportedCapability("IDLE")) => {}
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_session_idle_flow() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        idle: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move {
        let h = session.idle().await.unwrap();
        (session, h)
    });

    let tag = read_cmd_tag(&mut server_io).await;
    server_io.write_all(b"+ idling\r\n").await.unwrap();

    let (_session, handle) = task.await.unwrap();

    let stop_task = tokio::spawn(async move { handle.stop().await });
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"DONE\r\n");
    server_io
        .write_all(format!("{tag} OK IDLE done\r\n").as_bytes())
        .await
        .unwrap();
    stop_task.await.unwrap().unwrap();
}

