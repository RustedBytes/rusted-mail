// RFC conformance tests for outbound messages and SMTP submission.

fn outbound_request(value: serde_json::Value) -> SendRequest {
    let mut request = serde_json::json!({"to": ["you@example.com"], "subject": "s", "text": "body"});
    for (key, field) in value.as_object().unwrap() {
        request[key] = field.clone();
    }
    serde_json::from_value(request).unwrap()
}

fn attachment_value(content_type: &str, bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "attachments": [{
            "filename": "file.bin",
            "contentType": content_type,
            "base64": base64::prelude::BASE64_STANDARD.encode(bytes),
        }]
    })
}

fn compose_raw(value: serde_json::Value) -> Vec<u8> {
    compose_outbound_message(&account_with_credential(password()), outbound_request(value))
        .unwrap()
        .raw
}

fn assert_only_crlf(raw: &[u8]) {
    for (index, byte) in raw.iter().enumerate() {
        match byte {
            b'\n' => assert!(index > 0 && raw[index - 1] == b'\r', "bare LF at {index}"),
            b'\r' => assert_eq!(raw.get(index + 1), Some(&b'\n'), "bare CR at {index}"),
            _ => {}
        }
    }
}

fn unfolded_header(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw).replace("\r\n ", " ");
    text.split("\r\n")
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(&format!("{name}: ")).map(str::to_string))
}

#[test]
fn attachments_never_put_bare_line_breaks_on_the_wire() {
    let content = b"a\n.\nMAIL FROM:<x@example.com>\n\rb\0";
    let raw = compose_raw(attachment_value("text/plain", content));
    assert_only_crlf(&raw);
    let data = attachment_from_raw(1, &raw, 0).unwrap();
    assert_eq!(
        base64::prelude::BASE64_STANDARD.decode(data.base64).unwrap(),
        content
    );

    let raw = compose_raw(serde_json::json!({"text": "a\rb\nc\r\nd", "html": "<p>\r</p>"}));
    assert_only_crlf(&raw);
}

#[test]
fn attached_messages_use_only_identity_encodings() {
    let encoding = |bytes: &[u8]| {
        let raw = compose_raw(attachment_value("message/rfc822", bytes));
        assert_only_crlf(&raw);
        String::from_utf8_lossy(&raw).into_owned()
    };
    let eml = "Subject: x\n\nпривіт\n";
    let sent = encoding(eml.as_bytes());
    assert!(sent.contains("Content-Type: message/rfc822"));
    assert!(sent.contains("Content-Transfer-Encoding: 8bit"));

    let sent = encoding(b"Subject: x\r\n\r\nplain\r\n");
    assert!(sent.contains("Content-Type: message/rfc822"));
    assert!(!sent.contains("Content-Transfer-Encoding: base64"));

    let mut long = b"Subject: x\r\n\r\n".to_vec();
    long.extend(std::iter::repeat_n(b'a', 999));
    let sent = encoding(&long);
    assert!(!sent.contains("message/rfc822"));
    assert!(sent.contains("application/octet-stream"));
}

#[test]
fn custom_header_names_cannot_inject_headers() {
    for name in ["\tx\r\nBcc", "X\r\nFrom", "X\tY", "X Y", "X:Y", "", "Х"] {
        let request = outbound_request(serde_json::json!({
            "headers": [{"name": name, "value": "evil@example.com"}]
        }));
        assert!(
            matches!(
                build_message(&account_with_credential(password()), request),
                Err(MailJniError::InvalidRequest(_))
            ),
            "{name:?}"
        );
    }
}

#[test]
fn every_message_has_one_valid_message_id() {
    let id = unfolded_header(&compose_raw(serde_json::json!({})), "Message-ID").unwrap();
    assert!(id.starts_with('<') && id.ends_with("@example.com>"), "{id}");
    let other = unfolded_header(&compose_raw(serde_json::json!({})), "Message-ID").unwrap();
    assert_ne!(id, other);

    let raw = compose_raw(serde_json::json!({"messageId": "bare@example.com"}));
    assert_eq!(
        unfolded_header(&raw, "Message-ID").as_deref(),
        Some("<bare@example.com>")
    );

    let raw = compose_raw(serde_json::json!({
        "headers": [{"name": "Message-ID", "value": "<custom@example.com>"}]
    }));
    let text = String::from_utf8(raw).unwrap();
    assert_eq!(text.to_ascii_lowercase().matches("message-id:").count(), 1);

    for invalid in ["", "<a@x> <b@x>", "a@x\r\nBcc: e@x"] {
        let request = outbound_request(serde_json::json!({"messageId": invalid}));
        assert!(build_message(&account_with_credential(password()), request).is_err());
    }
}

#[test]
fn replies_built_from_parsed_messages_thread_correctly() {
    let raw = b"From: a@example.com\r\nMessage-ID: <m2@example.com>\r\n\
References: <m0@example.com>\r\n <m1@example.com>\r\nSubject: s\r\n\r\nx";
    let body = body_from_raw(1, raw, false);
    let request: ReplyRequest = serde_json::from_value(serde_json::json!({
        "originalMessageId": body.message_id.unwrap(),
        "originalReferences": body.references,
        "to": ["a@example.com"],
        "subject": "s",
        "text": "y",
    }))
    .unwrap();
    let raw = compose_outbound_message(
        &account_with_credential(password()),
        reply_to_send_request(request).unwrap(),
    )
    .unwrap()
    .raw;
    assert_eq!(
        unfolded_header(&raw, "In-Reply-To").as_deref(),
        Some("<m2@example.com>")
    );
    assert_eq!(
        unfolded_header(&raw, "References").as_deref(),
        Some("<m0@example.com> <m1@example.com> <m2@example.com>")
    );
}

#[test]
fn drafts_keep_bcc_and_do_not_need_recipients() {
    let account = account_with_credential(password());
    let with_bcc = serde_json::json!({"bcc": ["hidden@example.com"]});
    let draft = compose_draft_message(&account, outbound_request(with_bcc.clone())).unwrap();
    assert_eq!(
        unfolded_header(&draft.raw, "Bcc").as_deref(),
        Some("hidden@example.com")
    );
    assert_eq!(unfolded_header(&compose_raw(with_bcc), "Bcc"), None);

    let empty = serde_json::json!({"to": []});
    assert!(compose_draft_message(&account, outbound_request(empty.clone())).is_ok());
    assert!(compose_outbound_message(&account, outbound_request(empty)).is_err());
}

#[test]
fn parsed_addresses_can_be_used_as_recipients() {
    for name in [
        "Doe, John",
        "a@example.com",
        "Ann (Sales)",
        r#"Say "hi" \ now"#,
        "J. Doe",
        "Plain Name",
        "Олена",
    ] {
        let quoted = name.replace('\\', "\\\\").replace('"', "\\\"");
        let raw = format!("From: \"{quoted}\" <j@example.com>\r\nSubject: s\r\n\r\nx");
        let from = body_from_raw(1, raw.as_bytes(), false).from.unwrap();
        let sent = compose_raw(serde_json::json!({"to": [from]}));
        let reparsed = mail_parser::MessageParser::default().parse(&sent).unwrap();
        let to = reparsed.to().unwrap().first().unwrap();
        assert_eq!(to.name(), Some(name));
        assert_eq!(to.address(), Some("j@example.com"));
    }
}

#[test]
fn attachment_source_is_the_original_message_without_key_material() {
    let raw = compose_raw(attachment_value("text/plain", b"x"));
    assert_eq!(&*attachment_source_message(&raw, None).unwrap(), &raw[..]);
}

/// Serves implicit-TLS SMTP connections on localhost. `after_data` is sent once
/// the message arrives; `None` drops the connection instead. The returned
/// counter holds the number of messages received.
async fn scripted_smtp_server(
    auth_reply: &'static str,
    after_data: Option<&'static str>,
) -> (ServerConfig, Vec<u8>, std::sync::Arc<AtomicI64>) {
    use tokio::io::AsyncBufReadExt;

    let rcgen::CertifiedKey {
        cert, signing_key, ..
    } = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.der().to_vec();
    let tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        crate::internal_imap::tls::ring_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = std::sync::Arc::new(AtomicI64::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut stream = tokio::io::BufReader::new(tls);
            stream.write_all(b"220 mx\r\n").await.unwrap();
            let mut line = String::new();
            let mut in_data = false;
            loop {
                line.clear();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let reply = if in_data {
                    if line != ".\r\n" {
                        continue;
                    }
                    in_data = false;
                    counter.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = after_data else { break };
                    reply
                } else if line.starts_with("EHLO") {
                    "250-mx\r\n250 AUTH PLAIN XOAUTH2\r\n"
                } else if line.starts_with("AUTH") {
                    auth_reply
                } else if line.starts_with("DATA") {
                    in_data = true;
                    "354 go\r\n"
                } else {
                    "250 ok\r\n"
                };
                if stream.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    });
    let server = ServerConfig {
        host: "localhost".to_string(),
        port,
        tls: TlsMode::Tls,
        timeout_ms: 5_000,
    };
    (server, der, received)
}

async fn submit_to(
    server: &ServerConfig,
    trust_anchor: Vec<u8>,
) -> Result<String, crate::mail::SmtpSendError> {
    let account = account_with_credential(Credential::OAuth {
        access_token: "token".to_string(),
    });
    let composed = compose_outbound_message(&account, outbound_request(serde_json::json!({})));
    crate::mail::send_smtp_over_vetted_addrs(
        &account,
        server,
        &[],
        &[std::net::SocketAddr::from(([127, 0, 0, 1], server.port))],
        &composed.unwrap(),
        std::time::Duration::from_secs(5),
        &[trust_anchor],
    )
    .await
    .map(|response| response.message().collect())
}

#[test]
fn only_authentication_failures_are_marked_safe_to_retry() {
    use crate::mail::SmtpSendError;

    RUNTIME.block_on(async {
        let (server, anchor, received) =
            scripted_smtp_server("235 ok\r\n", Some("250 queued\r\n")).await;
        assert_eq!(submit_to(&server, anchor).await.unwrap(), "queued");
        assert_eq!(received.load(Ordering::SeqCst), 1);

        let (server, anchor, received) = scripted_smtp_server("535 expired\r\n", None).await;
        let error = submit_to(&server, anchor).await.unwrap_err();
        assert!(matches!(error, SmtpSendError::Auth(_)), "{error:?}");
        assert_eq!(received.load(Ordering::SeqCst), 0);

        // The server took the message but the reply was lost: not retryable.
        let (server, anchor, received) = scripted_smtp_server("235 ok\r\n", None).await;
        let error = submit_to(&server, anchor).await.unwrap_err();
        assert!(matches!(error, SmtpSendError::Smtp(_)), "{error:?}");
        assert_eq!(received.load(Ordering::SeqCst), 1);
    });
}
