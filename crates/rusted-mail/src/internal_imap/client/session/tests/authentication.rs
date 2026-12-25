// IMAP session: authentication.

#[tokio::test]
async fn test_session_login() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);

    let login_task =
        tokio::spawn(async move { session.login("user", Password::new("pass")).await });

    // Server reads `A0001 LOGIN "user" "pass"\r\n`
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("LOGIN \"user\" \"pass\""));
    let tag = cmd.split_whitespace().next().unwrap().to_owned();

    server_io
        .write_all(format!("{tag} OK [CAPABILITY IMAP4rev2 IDLE] LOGIN completed\r\n").as_bytes())
        .await
        .unwrap();

    let auth = login_task.await.unwrap().unwrap();
    // No second CAPABILITY round-trip — caps came from the response code.
    assert!(auth.capabilities.imap4rev2);
    assert!(auth.capabilities.idle);
}

#[tokio::test]
async fn test_session_login_falls_back_to_capability_round_trip() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);

    let login_task =
        tokio::spawn(async move { session.login("user", Password::new("pass")).await });

    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
        .await
        .unwrap();

    // Server now sees CAPABILITY round-trip.
    let tag2 = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(b"* CAPABILITY IMAP4rev2 STARTTLS UNSELECT\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag2} OK CAPABILITY done\r\n").as_bytes())
        .await
        .unwrap();

    let auth = login_task.await.unwrap().unwrap();
    assert!(auth.capabilities.imap4rev2);
    assert!(auth.capabilities.unselect);
}

#[tokio::test]
async fn test_compress_deflate_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = auth_session(client_io);

    let result = session.compress_deflate().await;
    assert!(matches!(
        result,
        Err(ClientError::UnsupportedCapability("COMPRESS=DEFLATE"))
    ));
}

#[tokio::test]
async fn test_compress_deflate_is_idempotent_after_success() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session_with_caps(
        client_io,
        Capabilities {
            compress_deflate: true,
            ..Default::default()
        },
    );

    let client_task = tokio::spawn(async move {
        session.compress_deflate().await?;
        session.compress_deflate().await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("COMPRESS DEFLATE"));
    let tag = cmd.split_whitespace().next().unwrap().to_owned();
    server_io
        .write_all(format!("{tag} OK DEFLATE active\r\n").as_bytes())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(1), client_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_enable_qresync_requires_capabilities() {
    let (client_io, _server_io) = duplex(1024);
    let mut session = auth_session(client_io);

    let result = session.enable_qresync().await;
    assert!(matches!(
        result,
        Err(ClientError::UnsupportedCapability("QRESYNC"))
    ));
}

#[tokio::test]
async fn test_enable_qresync_sends_enable_command() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session_with_caps(
        client_io,
        Capabilities {
            enable: true,
            qresync: true,
            ..Default::default()
        },
    );

    let client_task = tokio::spawn(async move { session.enable_qresync().await });
    let command = read_command(&mut server_io).await;
    assert!(command.contains("ENABLE QRESYNC"));
    let tag = command.split_whitespace().next().unwrap().to_owned();
    server_io
        .write_all(format!("{tag} OK ENABLE completed\r\n").as_bytes())
        .await
        .unwrap();

    client_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_examine_qresync_sends_parameters_and_returns_frames() {
    let (client_io, mut server_io) = duplex(4096);
    let session = auth_session_with_caps(
        client_io,
        Capabilities {
            qresync: true,
            ..Default::default()
        },
    );

    let client_task =
        tokio::spawn(async move { session.examine_qresync("Projects", 99, 777, "1:5,9").await });
    let command = read_command(&mut server_io).await;
    assert!(command.contains(r#"EXAMINE "Projects" (QRESYNC (99 777 1:5,9))"#));
    let tag = command.split_whitespace().next().unwrap().to_owned();
    server_io
        .write_all(b"* VANISHED (EARLIER) 2:3\r\n")
        .await
        .unwrap();
    server_io
        .write_all(b"* 4 FETCH (UID 9 MODSEQ (888))\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK [HIGHESTMODSEQ 888] EXAMINE completed\r\n").as_bytes())
        .await
        .unwrap();

    let (_selected, frames) = client_task.await.unwrap().unwrap();
    assert_eq!(frames.len(), 3);
    assert!(String::from_utf8_lossy(&frames[0]).contains("VANISHED"));
    assert!(String::from_utf8_lossy(&frames[1]).contains("FETCH"));
    assert!(String::from_utf8_lossy(&frames[2]).contains("HIGHESTMODSEQ"));
}

#[tokio::test]
async fn test_login_escapes_quote_and_backslash() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);

    let login_task = tokio::spawn(async move {
        session
            .login("user\"with\\specials", Password::new("p@ss\"\\"))
            .await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    // Both quote and backslash must be escaped on the wire.
    assert!(cmd.contains(r#"LOGIN "user\"with\\specials" "p@ss\"\\""#));
    let tag = cmd.split_whitespace().next().unwrap().to_owned();
    // Include [CAPABILITY] response code to skip the explicit refresh.
    server_io
        .write_all(format!("{tag} OK [CAPABILITY IMAP4rev2] done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = login_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_login_rejects_8bit_password() {
    let (client_io, _server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let r = session.login("user", Password::new("café")).await;
    assert!(matches!(r, Err(ClientError::CommandFailed(_))));
}

#[tokio::test]
async fn test_login_failure() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let task = tokio::spawn(async move { session.login("user", Password::new("pass")).await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} NO authentication failed\r\n").as_bytes())
        .await
        .unwrap();
    match task.await.unwrap() {
        Err(ClientError::CommandFailed(t)) => assert!(t.contains("authentication")),
        _ => panic!("unexpected variant"),
    }
}

#[tokio::test]
async fn test_authenticate_plain() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let task = tokio::spawn(async move {
        session
            .authenticate_plain("user", &Password::new("pass"))
            .await
    });

    // Server sees `A0001 AUTHENTICATE PLAIN\r\n`
    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("AUTHENTICATE PLAIN"));
    let tag = cmd.split_whitespace().next().unwrap().to_owned();

    // Send continuation
    server_io.write_all(b"+ \r\n").await.unwrap();

    // Read base64 SASL payload
    let n = server_io.read(&mut buf).await.unwrap();
    let payload_b64 = String::from_utf8_lossy(&buf[..n]).trim_end().to_string();
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .unwrap();
    assert_eq!(payload, b"\0user\0pass");

    server_io
        .write_all(format!("{tag} OK [CAPABILITY IMAP4rev2] auth done\r\n").as_bytes())
        .await
        .unwrap();

    let _auth = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_authenticate_plain_failure() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let task = tokio::spawn(async move {
        session
            .authenticate_plain("user", &Password::new("pass"))
            .await
    });

    let tag = read_cmd_tag(&mut server_io).await;
    server_io.write_all(b"+ \r\n").await.unwrap();
    let mut buf = [0u8; 1024];
    let _ = server_io.read(&mut buf).await.unwrap();
    server_io
        .write_all(format!("{tag} NO bad creds\r\n").as_bytes())
        .await
        .unwrap();

    assert!(matches!(
        task.await.unwrap(),
        Err(ClientError::CommandFailed(_))
    ));
}

#[tokio::test]
async fn test_authenticate_xoauth2() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session_with_caps(
        client_io,
        Capabilities {
            auth_xoauth2: true,
            ..Default::default()
        },
    );
    let task = tokio::spawn(async move {
        session
            .authenticate_xoauth2("user@example.com", &OAuthToken::new("access-token"))
            .await
    });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains("AUTHENTICATE XOAUTH2"));
    let tag = cmd.split_whitespace().next().unwrap().to_owned();

    server_io.write_all(b"+ \r\n").await.unwrap();
    let n = server_io.read(&mut buf).await.unwrap();
    let payload_b64 = String::from_utf8_lossy(&buf[..n]).trim_end().to_string();
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .unwrap();
    assert_eq!(
        payload,
        b"user=user@example.com\x01auth=Bearer access-token\x01\x01"
    );

    server_io
        .write_all(format!("{tag} OK [CAPABILITY IMAP4rev2] auth done\r\n").as_bytes())
        .await
        .unwrap();

    let auth = task.await.unwrap().unwrap();
    assert!(auth.capabilities.imap4rev2);
}

#[tokio::test]
async fn test_authenticate_xoauth2_requires_capability() {
    let (client_io, _server_io) = duplex(1024);
    let session = unauth_session(client_io);
    match session
        .authenticate_xoauth2("user@example.com", &OAuthToken::new("access-token"))
        .await
    {
        Err(ClientError::UnsupportedCapability("AUTH=XOAUTH2")) => {}
        _ => panic!("unexpected variant"),
    }
}


#[tokio::test]
async fn test_login_is_not_sent_when_disabled() {
    let (client_io, _server_io) = duplex(1024);
    let session = unauth_session_with_caps(
        client_io,
        Capabilities::from_atoms(&["IMAP4rev1", "LOGINDISABLED"]),
    );
    assert!(matches!(
        session.login("user", Password::new("pass")).await,
        Err(ClientError::UnsupportedCapability("LOGIN"))
    ));
}

#[tokio::test]
async fn test_authenticate_rejected_before_continuation_fails_promptly() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let password = Password::new("pass");
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        let reply = format!("{tag} NO unsupported mechanism\r\n");
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(session.authenticate_plain("user", &password), server)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(ClientError::CommandFailed(_))));
}

#[tokio::test]
async fn test_xoauth2_error_challenge_is_answered() {
    let (client_io, mut server_io) = duplex(1024);
    let session = unauth_session_with_caps(
        client_io,
        Capabilities::from_atoms(&["IMAP4rev1", "AUTH=XOAUTH2"]),
    );
    let token = OAuthToken::new("expired");
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        server_io.write_all(b"+ \r\n").await.unwrap();
        read_command(&mut server_io).await;
        server_io
            .write_all(b"+ eyJzdGF0dXMiOiI0MDAifQ==\r\n")
            .await
            .unwrap();
        assert_eq!(read_command(&mut server_io).await, "\r\n");
        let reply = format!("{tag} NO SASL authentication failed\r\n");
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(session.authenticate_xoauth2("user", &token), server)
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(ClientError::CommandFailed(text)) if text.contains("SASL")),
    );
}
