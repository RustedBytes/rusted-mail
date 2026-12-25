// IMAP session: messages.

#[tokio::test]
async fn test_session_create_rename_subscribe_delete_mailbox() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let task = tokio::spawn(async move {
        session.create_mailbox("Projects").await?;
        session.rename_mailbox("Projects", "Projects 2026").await?;
        session.subscribe_mailbox("Projects 2026").await?;
        session.unsubscribe_mailbox("Projects 2026").await?;
        session.delete_mailbox("Projects 2026").await
    });

    for expected in [
        r#"CREATE "Projects""#,
        r#"RENAME "Projects" "Projects 2026""#,
        r#"SUBSCRIBE "Projects 2026""#,
        r#"UNSUBSCRIBE "Projects 2026""#,
        r#"DELETE "Projects 2026""#,
    ] {
        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(cmd.contains(expected), "{cmd}");
        let tag = cmd.split_whitespace().next().unwrap();
        server_io
            .write_all(format!("{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
    }

    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_append_message() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let message = b"From: me@example.com\r\nSubject: Draft\r\n\r\nBody";
    let task = tokio::spawn(async move { session.append_message("Drafts", message).await });

    let mut buf = [0u8; 1024];
    let n = server_io.read(&mut buf).await.unwrap();
    let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cmd.contains(r#"APPEND "Drafts" {44}"#), "{cmd}");
    let tag = cmd.split_whitespace().next().unwrap().to_owned();

    server_io.write_all(b"+ ready\r\n").await.unwrap();
    let mut payload = vec![0u8; message.len() + 2];
    server_io.read_exact(&mut payload).await.unwrap();
    assert_eq!(
        payload,
        b"From: me@example.com\r\nSubject: Draft\r\n\r\nBody\r\n"
    );

    server_io
        .write_all(format!("{tag} OK APPEND done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_fetch_raw() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.fetch_raw("1", "ALL").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let _ = task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_session_fetch_structured() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move {
        session
            .fetch("1", "(UID FLAGS INTERNALDATE RFC822.SIZE BODY[])")
            .await
    });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
            .write_all(
                b"* 1 FETCH (FLAGS (\\Seen \\Flagged) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" RFC822.SIZE 4242 BODY[] {10}\r\n0123456789 UID 123)\r\n",
            )
            .await
            .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let results = task.await.unwrap().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].seq, 1);
    assert_eq!(results[0].uid, Some(123));
    assert_eq!(results[0].flags, vec!["\\Seen", "\\Flagged"]);
    assert_eq!(
        results[0].internal_date.as_deref(),
        Some("17-Jul-1996 02:44:25 -0700")
    );
    assert_eq!(results[0].size, Some(4242));
    assert_eq!(results[0].body.as_deref(), Some(&b"0123456789"[..]));
}

#[tokio::test]
async fn test_session_uid_fetch_copy_and_move() {
    let (client_io, mut server_io) = duplex(1024);
    let caps = Capabilities {
        move_ext: true,
        ..Default::default()
    };
    let mut session = selected_session_with_caps(client_io, caps);
    let task = tokio::spawn(async move {
        let fetched = session.uid_fetch("42", "UID BODY[]").await?;
        session.uid_copy("42", "Archive").await?;
        session.uid_move("42", "Trash").await?;
        Ok::<_, ClientError>(fetched)
    });

    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(b"* 7 FETCH (UID 42 BODY[] {4}\r\ntest)\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();

    for expected in [r#"UID COPY 42 "Archive""#, r#"UID MOVE 42 "Trash""#] {
        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(cmd.contains(expected), "{cmd}");
        let tag = cmd.split_whitespace().next().unwrap();
        server_io
            .write_all(format!("{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
    }

    let fetched = task.await.unwrap().unwrap();
    assert_eq!(fetched[0].seq, 7);
    assert_eq!(fetched[0].uid, Some(42));
    assert_eq!(fetched[0].body.as_deref(), Some(&b"test"[..]));
}

#[tokio::test]
async fn test_session_fetch_body_helper() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let task = tokio::spawn(async move { session.fetch_body("1").await });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(b"* 1 FETCH (BODY[] {10}\r\n0123456789)\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap(), Some("0123456789".to_string()));
}

#[tokio::test]
async fn test_session_transition_transport() {
    let (client_io, _server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let _ = session.transition_transport::<crate::internal_imap::client::PlainText>();
}

#[tokio::test]
async fn test_session_events() {
    let (client_io, _server_io) = duplex(1024);
    let session = unauth_session(client_io);
    let _ = session.events();
}

#[tokio::test]
async fn test_refresh_capabilities_explicit() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = unauth_session(client_io);
    let task = tokio::spawn(async move {
        let r = session.refresh_capabilities().await;
        (session, r)
    });
    let tag = read_cmd_tag(&mut server_io).await;
    server_io
        .write_all(b"* CAPABILITY IMAP4rev2 IDLE\r\n")
        .await
        .unwrap();
    server_io
        .write_all(format!("{tag} OK done\r\n").as_bytes())
        .await
        .unwrap();
    let (session, r) = task.await.unwrap();
    r.unwrap();
    assert!(session.capabilities.imap4rev2);
    assert!(session.capabilities.idle);
}


#[tokio::test]
async fn test_append_rejection_is_reported() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = auth_session(client_io);
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        let reply = format!("{tag} NO [TRYCREATE] no such mailbox\r\n");
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(session.append_message("Sent", b"x"), server)
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(ClientError::CommandFailed(text)) if text == "no such mailbox"),
    );
    assert!(!session.is_broken());
}

#[tokio::test]
async fn test_uid_fetch_returns_more_messages_than_the_event_buffer_holds() {
    const COUNT: u32 = 1500;
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        for n in 1..=COUNT {
            let frame = format!("* {n} FETCH (UID {n} FLAGS ())\r\n");
            server_io.write_all(frame.as_bytes()).await.unwrap();
        }
        let reply = format!("{tag} OK done\r\n");
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::join!(session.uid_fetch("1:*", "(UID FLAGS)"), server);
    let uids: Vec<_> = result.unwrap().into_iter().filter_map(|m| m.uid).collect();
    assert_eq!(uids, (1..=COUNT).collect::<Vec<_>>());
}

#[tokio::test]
async fn test_uid_fetch_accepts_modseq_and_skips_unsolicited_updates() {
    let (client_io, mut server_io) = duplex(1024);
    let mut session = selected_session(client_io);
    let server = async {
        let command = read_command(&mut server_io).await;
        let tag = command.split_whitespace().next().unwrap();
        let reply = format!(
            "* 7 FETCH (FLAGS (\\Seen) MODSEQ (13))\r\n\
             * 5 FETCH (MODSEQ (12) UID 9 BODY[] {{14}}\r\n( MODSEQ (1)\r\n)\r\n\
             * 6 FETCH (UID 10 BODY[] {{12}}\r\n MODSEQ (99) MODSEQ (18446744073709551615))\r\n\
             {tag} OK done\r\n"
        );
        server_io.write_all(reply.as_bytes()).await.unwrap();
    };
    let (result, ()) = tokio::join!(session.uid_fetch("9:10", "(UID BODY[])"), server);
    let messages: Vec<_> = result
        .unwrap()
        .into_iter()
        .map(|message| (message.uid, message.body.unwrap()))
        .collect();
    assert_eq!(
        messages,
        [
            (Some(9), b"( MODSEQ (1)\r\n".to_vec()),
            (Some(10), b" MODSEQ (99)".to_vec()),
        ]
    );
}
