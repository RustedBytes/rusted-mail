// transport tests.

#[test]
fn scripted_imap_integration_auth_fetch_search_store_move_delete() {
    RUNTIME.block_on(async {
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let caps = Capabilities {
            move_ext: true,
            uidplus: true,
            ..Default::default()
        };
        let session = Session::<Unauthenticated, Tls>::new(RawClient::new(client_io), caps);

        let client = tokio::spawn(async move {
            let auth = session
                .authenticate_plain("user@domain.tld", &Password::new("maik-password".to_string()))
                .await?;
            let mut selected = auth.select("INBOX").await?;
            let fetched = selected
                .uid_fetch(
                    "42",
                    "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])",
                )
                .await?;
            let searched = selected.uid_search_raw("SUBJECT \"Project\"").await?;
            selected
                .uid_store("42", StoreAction::Add, &[Flag::Flagged])
                .await?;
            selected.uid_copy("42", "Archive").await?;
            selected.uid_move("42", "Trash").await?;
            selected.uid_expunge("42").await?;
            selected.expunge().await?;
            selected.logout().await?;
            Ok::<_, ClientError>((fetched, searched))
        });

        let auth_command = read_imap_command(&mut server_io).await;
        assert!(auth_command.contains("AUTHENTICATE PLAIN"), "{auth_command}");
        let auth_tag = imap_tag(&auth_command);
        server_io.write_all(b"+ \r\n").await.unwrap();

        let payload = read_imap_command(&mut server_io).await;
        let decoded = base64::prelude::BASE64_STANDARD
            .decode(payload.trim())
            .unwrap();
        assert_eq!(decoded, b"\0user@domain.tld\0maik-password");
        write_imap_tagged_ok(
            &mut server_io,
            &auth_tag,
            Some("[CAPABILITY IMAP4rev1 MOVE UIDPLUS]"),
        )
        .await;

        let select_command = read_imap_command(&mut server_io).await;
        assert!(select_command.contains("SELECT \"INBOX\""), "{select_command}");
        let tag = imap_tag(&select_command);
        server_io
            .write_all(b"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted)\r\n* 3 EXISTS\r\n")
            .await
            .unwrap();
        write_imap_tagged_ok(&mut server_io, &tag, Some("[READ-WRITE]")).await;

        let fetch_command = read_imap_command(&mut server_io).await;
        assert!(fetch_command.contains("UID FETCH 42"), "{fetch_command}");
        let tag = imap_tag(&fetch_command);
        server_io
            .write_all(
                b"* 7 FETCH (UID 42 FLAGS (\\Seen) INTERNALDATE \"01-Jul-2026 10:00:00 +0000\" RFC822.SIZE 12 BODY[] {12}\r\nHello world!)\r\n",
            )
            .await
            .unwrap();
        write_imap_tagged_ok(&mut server_io, &tag, None).await;

        let search_command = read_imap_command(&mut server_io).await;
        assert!(
            search_command.contains("UID SEARCH SUBJECT \"Project\""),
            "{search_command}"
        );
        let tag = imap_tag(&search_command);
        server_io.write_all(b"* SEARCH 42 43\r\n").await.unwrap();
        write_imap_tagged_ok(&mut server_io, &tag, None).await;

        for expected in [
            "UID STORE 42 +FLAGS (\\Flagged)",
            "UID COPY 42 \"Archive\"",
            "UID MOVE 42 \"Trash\"",
            "UID EXPUNGE 42",
            "EXPUNGE",
        ] {
            let command = read_imap_command(&mut server_io).await;
            assert!(command.contains(expected), "{command}");
            let tag = imap_tag(&command);
            if expected == "EXPUNGE" {
                server_io.write_all(b"* 7 EXPUNGE\r\n").await.unwrap();
            }
            write_imap_tagged_ok(&mut server_io, &tag, None).await;
        }

        let logout_command = read_imap_command(&mut server_io).await;
        assert!(logout_command.contains("LOGOUT"), "{logout_command}");
        let tag = imap_tag(&logout_command);
        server_io.write_all(b"* BYE logging out\r\n").await.unwrap();
        write_imap_tagged_ok(&mut server_io, &tag, None).await;

        let (fetched, searched) = client.await.unwrap().unwrap();
        assert_eq!(searched, vec![42, 43]);
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].seq, 7);
        assert_eq!(fetched[0].uid, Some(42));
        assert_eq!(fetched[0].flags, vec!["\\Seen"]);
        assert_eq!(fetched[0].size, Some(12));
        assert_eq!(fetched[0].body.as_deref(), Some(&b"Hello world!"[..]));
    });
}

#[test]
fn scripted_imap_integration_reports_unsupported_capabilities_and_failures() {
    RUNTIME.block_on(async {
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let unauth = Session::<Unauthenticated, Tls>::new(
            RawClient::new(client_io),
            Capabilities::default(),
        );
        assert!(matches!(
            unauth
                .authenticate_xoauth2("user@domain.tld", &OAuthToken::new("token".to_string()))
                .await,
            Err(ClientError::UnsupportedCapability("AUTH=XOAUTH2"))
        ));

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let session = Session::<Unauthenticated, Tls>::new(
            RawClient::new(client_io),
            Capabilities::default(),
        );
        let client = tokio::spawn(async move {
            let auth = session
                .authenticate_plain(
                    "user@domain.tld",
                    &Password::new("maik-password".to_string()),
                )
                .await?;
            auth.select("INBOX").await
        });

        let command = read_imap_command(&mut server_io).await;
        let tag = imap_tag(&command);
        server_io.write_all(b"+ \r\n").await.unwrap();
        let _payload = read_imap_command(&mut server_io).await;
        write_imap_tagged_ok(&mut server_io, &tag, Some("[CAPABILITY IMAP4rev1]")).await;

        let command = read_imap_command(&mut server_io).await;
        let tag = imap_tag(&command);
        write_imap_tagged_ok(&mut server_io, &tag, Some("[READ-WRITE]")).await;

        let mut selected = client.await.unwrap().unwrap();
        assert!(matches!(
            selected.uid_expunge("42").await,
            Err(ClientError::UnsupportedCapability("UIDPLUS"))
        ));
        assert!(matches!(
            selected.uid_move("42", "Trash").await,
            Err(ClientError::UnsupportedCapability("MOVE"))
        ));
        assert!(matches!(
            selected
                .uid_sort("DATE", "UTF-8", SearchQuery::new(SearchKey::All))
                .await,
            Err(ClientError::UnsupportedCapability("SORT"))
        ));
        assert!(matches!(
            selected
                .uid_thread("REFERENCES", "UTF-8", SearchQuery::new(SearchKey::All))
                .await,
            Err(ClientError::UnsupportedCapability("THREAD"))
        ));
        assert!(matches!(
            selected.idle().await,
            Err(ClientError::UnsupportedCapability("IDLE"))
        ));

        let search_task = tokio::spawn(async move { selected.uid_search_raw("ALL").await });
        let command = read_imap_command(&mut server_io).await;
        let tag = imap_tag(&command);
        server_io
            .write_all(format!("{tag} BAD scripted failure\r\n").as_bytes())
            .await
            .unwrap();
        assert!(matches!(
            search_task.await.unwrap(),
            Err(ClientError::CommandFailed(message)) if message.contains("scripted failure")
        ));

        let (client_io, server_io) = tokio::io::duplex(1024);
        drop(server_io);
        let mut disconnected = Session::<Unauthenticated, Tls>::new(
            RawClient::new(client_io),
            Capabilities::default(),
        );
        assert!(matches!(
            disconnected.noop().await,
            Err(ClientError::ConnectionClosed)
        ));
    });
}

#[cfg(feature = "maik-integration")]
#[test]
fn maik_smtp_integration_sends_plain_text_message() {
    RUNTIME.block_on(async {
        let server = test_smtp_server().await;

        let envelope = test_smtp_envelope(["recipient@domain.tld"]);
        test_smtp_transport(&server)
            .send_raw(&envelope, b"Hello from mail-jni")
            .await
            .unwrap();

        server.assert_message(
            "user@domain.tld",
            &["recipient@domain.tld"],
            "Hello from mail-jni",
        );
    });
}

#[cfg(feature = "maik-integration")]
#[test]
fn maik_smtp_integration_sends_all_envelope_recipients() {
    RUNTIME.block_on(async {
        let server = test_smtp_server().await;

        let envelope =
            test_smtp_envelope(["to@domain.tld", "copy@domain.tld", "hidden@domain.tld"]);
        test_smtp_transport(&server)
            .send_raw(&envelope, b"Envelope recipient coverage")
            .await
            .unwrap();

        server.assert_message(
            "user@domain.tld",
            &["to@domain.tld", "copy@domain.tld", "hidden@domain.tld"],
            "Envelope recipient coverage",
        );
    });
}

#[cfg(feature = "maik-integration")]
#[test]
fn maik_smtp_integration_rejects_bad_password() {
    RUNTIME.block_on(async {
        let server = test_smtp_server().await;

        let request = SendRequest {
            from: None,
            to: vec!["recipient@domain.tld".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            subject: "Bad password".to_string(),
            text: Some("This should not be accepted".to_string()),
            html: None,
            message_id: None,
            in_reply_to: None,
            references: Vec::new(),
            priority: None,
            headers: Vec::new(),
            attachments: Vec::new(),
            crypto: None,
        };
        let message = build_message(&test_smtp_account(), request).unwrap();

        let transport =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server.host().clone())
                .port(server.port())
                .credentials(SmtpCredentials::new(
                    "user@domain.tld".to_string(),
                    "wrong-password".to_string(),
                ))
                .authentication(vec![Mechanism::Plain])
                .build();

        assert!(transport.send(message).await.is_err());
    });
}

#[cfg(feature = "maik-integration")]
#[test]
fn maik_smtp_integration_fails_required_starttls_with_untrusted_cert() {
    RUNTIME.block_on(async {
        let server = test_smtp_server().await;

        let request = SendRequest {
            from: None,
            to: vec!["recipient@domain.tld".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            subject: "STARTTLS failure".to_string(),
            text: Some("This should fail before DATA".to_string()),
            html: None,
            message_id: None,
            in_reply_to: None,
            references: Vec::new(),
            priority: None,
            headers: Vec::new(),
            attachments: Vec::new(),
            crypto: None,
        };
        let message = build_message(&test_smtp_account(), request).unwrap();
        let tls = TlsParameters::new(server.host().clone()).unwrap();
        let transport =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server.host().clone())
                .port(server.port())
                .tls(SmtpTls::Required(tls))
                .credentials(SmtpCredentials::new(
                    "user@domain.tld".to_string(),
                    "maik-password".to_string(),
                ))
                .authentication(vec![Mechanism::Plain])
                .build();

        assert!(transport.send(message).await.is_err());
    });
}

