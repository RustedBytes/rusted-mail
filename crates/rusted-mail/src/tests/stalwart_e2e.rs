// End-to-end coverage against one real Stalwart instance.
//
// Every operation below enters through rusted-mail's typed public API. The
// Docker fixture supplies SMTP, IMAP, POP3, and JMAP for the same account.

fn stalwart_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set by test-stalwart-e2e.sh"))
}

fn stalwart_port(name: &str) -> u16 {
    stalwart_env(name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} must be a valid TCP port"))
}

async fn wait_for_imap_uid(session: &crate::ImapSession, subject: &str) -> u32 {
    for _ in 0..60 {
        if let Ok(uids) = session
            .search(crate::SearchOptions::new().subject(subject))
            .await
            && let Some(uid) = uids.last()
        {
            return *uid;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("SMTP delivery with subject {subject:?} did not appear in IMAP");
}

async fn wait_for_jmap_id(session: &crate::JmapSession, subject: &str) -> String {
    for _ in 0..60 {
        if let Ok(result) = session
            .query_emails(crate::JmapEmailQuery::new().subject(subject))
            .await
            && let Some(id) = result.ids.last()
        {
            return id.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("SMTP delivery with subject {subject:?} did not appear in JMAP");
}

#[test]
#[ignore = "requires Stalwart; run scripts/test-stalwart-e2e.sh"]
fn stalwart_e2e_all_protocols() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("create Tokio runtime");

    runtime.block_on(async {
        use base64::Engine as _;

        let host = stalwart_env("STALWART_HOST");
        let email = stalwart_env("STALWART_EMAIL");
        let password = stalwart_env("STALWART_ACCOUNT_PASSWORD");
        let smtp_port = stalwart_port("STALWART_SMTP_PORT");
        let imap_port = stalwart_port("STALWART_IMAP_PORT");
        let pop3_port = stalwart_port("STALWART_POP3_PORT");
        let https_port = stalwart_port("STALWART_HTTPS_PORT");
        let certificate = base64::engine::general_purpose::STANDARD
            .decode(stalwart_env("STALWART_CA_DER_BASE64"))
            .expect("decode Stalwart test certificate");

        let engine = crate::MailEngine::builder()
            .timeout(std::time::Duration::from_secs(30))
            .allow_private_network_target(&host)
            .allow_port(smtp_port)
            .allow_port(imap_port)
            .allow_port(pop3_port)
            .allow_port(https_port)
            .add_trusted_root_certificate_der(certificate)
            .build()
            .await
            .expect("configure rusted-mail for the local Stalwart fixture");

        let account = crate::AccountConfig::builder(&email)
            .username(&email)
            .credentials(crate::Credentials::password(&password))
            .imap(crate::ServerConfig::tls(&host, imap_port))
            .smtp(crate::ServerConfig::tls(&host, smtp_port))
            .build()
            .expect("build Stalwart IMAP/SMTP account");
        let imap = engine
            .connect_imap(account)
            .await
            .expect("connect and authenticate with Stalwart IMAP");

        let capabilities = imap
            .capabilities(true)
            .await
            .expect("read Stalwart IMAP capabilities");
        assert!(capabilities.imap4rev1 || capabilities.imap4rev2);
        assert!(imap
            .list_mailboxes()
            .await
            .expect("list IMAP mailboxes")
            .iter()
            .any(|mailbox| mailbox.name.eq_ignore_ascii_case("INBOX")));

        let run_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after Unix epoch")
            .as_nanos();
        let subject = format!("rusted-mail Stalwart E2E {run_id}");
        let body_text = format!("all-protocol fixture body {run_id}");
        let attachment_bytes = format!("stalwart attachment {run_id}").into_bytes();
        let message = crate::Message::builder()
            .from(&email)
            .to(&email)
            .reply_to(&email)
            .subject(&subject)
            .text(&body_text)
            .html(format!("<p>{body_text}</p>"))
            .attachment(crate::Attachment::bytes(
                "fixture.txt",
                "text/plain",
                &attachment_bytes,
            ))
            .build()
            .expect("build SMTP message");
        let send = imap
            .send(message)
            .await
            .expect("send through authenticated Stalwart SMTP submission TLS");
        assert!(send.accepted, "SMTP response was {}", send.response);

        let uid = wait_for_imap_uid(&imap, &subject).await;
        let summaries = imap
            .fetch(crate::FetchOptions::new(uid.to_string()))
            .await
            .expect("fetch IMAP summary");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].subject.as_deref(), Some(subject.as_str()));
        assert_eq!(summaries[0].attachment_count, 1);

        let body = imap
            .fetch_body(
                uid,
                crate::BodyOptions::default()
                    .mark_seen(true)
                    .include_raw(true),
            )
            .await
            .expect("fetch and parse IMAP message body");
        assert!(body.text.as_deref().is_some_and(|text| text.contains(&body_text)));
        assert!(body.raw.contains(&subject));
        assert_eq!(body.attachments.len(), 1);
        let attachment = imap
            .fetch_attachment(uid, 0, crate::BodyOptions::default())
            .await
            .expect("fetch IMAP attachment");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(attachment.base64)
                .expect("decode IMAP attachment"),
            attachment_bytes
        );
        let message_set = crate::MessageSet::new("INBOX", uid.to_string());
        imap.mark_read(&message_set, true)
            .await
            .expect("set IMAP seen flag");
        imap.set_flag(&message_set, "\\Flagged", true)
            .await
            .expect("set IMAP flagged flag");

        let imap_mailbox = format!("rusted-mail-imap-{run_id}");
        let renamed_imap_mailbox = format!("{imap_mailbox}-renamed");
        imap.create_mailbox(&imap_mailbox)
            .await
            .expect("create IMAP mailbox");
        imap.rename_mailbox(&imap_mailbox, &renamed_imap_mailbox)
            .await
            .expect("rename IMAP mailbox");
        imap.set_subscribed(&renamed_imap_mailbox, true)
            .await
            .expect("subscribe IMAP mailbox");
        imap.delete_mailbox(&renamed_imap_mailbox)
            .await
            .expect("delete IMAP mailbox");

        let jmap_config = crate::JmapAccountConfig::builder(format!(
            "https://{host}:{https_port}"
        ))
        .username(&email)
        .credentials(crate::Credentials::password(&password))
        .trusted_host(&host)
        .build()
        .expect("build Stalwart JMAP account");
        let jmap = engine
            .connect_jmap(jmap_config)
            .await
            .expect("discover and authenticate with Stalwart JMAP");
        let session_info = jmap.session_info().await.expect("read JMAP session metadata");
        assert_eq!(session_info.username, email);
        assert!(!session_info.accounts.is_empty());
        let jmap_mailboxes = jmap.list_mailboxes().await.expect("list JMAP mailboxes");
        assert!(jmap_mailboxes
            .iter()
            .any(|mailbox| mailbox.role.as_deref() == Some("INBOX")));

        let email_id = wait_for_jmap_id(&jmap, &subject).await;
        let jmap_email = jmap.get_email(&email_id).await.expect("fetch JMAP email");
        assert_eq!(jmap_email.subject.as_deref(), Some(subject.as_str()));
        assert!(jmap_email.has_attachment);
        assert_eq!(jmap_email.attachments.len(), 1);
        jmap.set_email_keyword(&email_id, "$flagged", true)
            .await
            .expect("set JMAP keyword");
        assert!(jmap
            .get_email(&email_id)
            .await
            .expect("refetch JMAP email")
            .keywords
            .iter()
            .any(|keyword| keyword == "$flagged"));

        let jmap_mailbox = jmap
            .create_mailbox(format!("rusted-mail-jmap-{run_id}"), None)
            .await
            .expect("create JMAP mailbox");
        let renamed_jmap_mailbox = format!("rusted-mail-jmap-{run_id}-renamed");
        jmap.rename_mailbox(&jmap_mailbox.id, &renamed_jmap_mailbox)
            .await
            .expect("rename JMAP mailbox");
        assert_eq!(
            jmap.get_mailbox(&jmap_mailbox.id)
                .await
                .expect("fetch renamed JMAP mailbox")
                .name
                .as_deref(),
            Some(renamed_jmap_mailbox.as_str())
        );
        jmap.delete_mailbox(&jmap_mailbox.id, false)
            .await
            .expect("delete JMAP mailbox");

        let pop3_account = crate::Pop3AccountConfig::builder(&email)
            .username(&email)
            .credentials(crate::Credentials::password(&password))
            .server(crate::Pop3ServerConfig::tls(&host, pop3_port))
            .build()
            .expect("build Stalwart POP3 account");
        let pop3 = engine
            .connect_pop3(pop3_account)
            .await
            .expect("connect and authenticate with Stalwart POP3S");
        let pop3_capabilities = pop3.capabilities().await.expect("read POP3 capabilities");
        assert!(pop3_capabilities.uidl);
        let status = pop3.status().await.expect("read POP3 mailbox status");
        assert!(status.message_count >= 1);
        let messages = pop3.list().await.expect("list POP3 messages");
        assert!(messages.iter().all(|message| message.unique_id.is_some()));

        let mut matching_pop3_sequence = None;
        for message in messages {
            let retrieved = pop3
                .retrieve(message.sequence_number, crate::BodyOptions::default())
                .await
                .expect("retrieve and parse POP3 message");
            if retrieved.body.subject.as_deref() == Some(subject.as_str()) {
                assert!(retrieved
                    .body
                    .text
                    .as_deref()
                    .is_some_and(|text| text.contains(&body_text)));
                let raw = pop3
                    .retrieve_raw(message.sequence_number)
                    .await
                    .expect("retrieve raw POP3 message");
                assert!(String::from_utf8_lossy(&raw).contains(&subject));
                matching_pop3_sequence = Some(message.sequence_number);
                break;
            }
        }
        let sequence = matching_pop3_sequence.expect("find the SMTP delivery over POP3");
        pop3.noop().await.expect("POP3 NOOP");
        pop3.delete(sequence).await.expect("mark POP3 message deleted");
        pop3.reset().await.expect("reset POP3 deletion marks");
        pop3.close().await.expect("close POP3 session cleanly");

        jmap.close().await.expect("close JMAP session");
        imap.close().await.expect("close IMAP session");
    });
}
