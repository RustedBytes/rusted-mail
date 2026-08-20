// Inbucket end-to-end tests.
//
// Inbucket intentionally exposes unauthenticated plaintext SMTP, while the
// public rusted-mail SMTP account transport requires authenticated
// TLS/STARTTLS. The test therefore delivers the production-composed message
// through a test-only plaintext SMTP transport. It then uses rusted-mail's
// public POP3 API end to end; Inbucket's REST API is the external oracle.

#[derive(Debug, serde::Deserialize)]
struct InbucketMessageHeader {
    id: String,
    subject: String,
}

#[derive(Debug, serde::Deserialize)]
struct InbucketMessageBody {
    text: String,
    html: String,
}

#[derive(Debug, serde::Deserialize)]
struct InbucketAttachment {
    filename: String,
    #[serde(rename = "content-type")]
    content_type: String,
    #[serde(rename = "download-link")]
    download_link: String,
}

#[derive(Debug, serde::Deserialize)]
struct InbucketMessage {
    from: String,
    to: Vec<String>,
    subject: String,
    header: std::collections::HashMap<String, Vec<String>>,
    body: InbucketMessageBody,
    attachments: Vec<InbucketAttachment>,
}

fn inbucket_smtp_host() -> String {
    std::env::var("INBUCKET_SMTP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn inbucket_smtp_port() -> u16 {
    std::env::var("INBUCKET_SMTP_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(12_500)
}

fn inbucket_pop3_host() -> String {
    std::env::var("INBUCKET_POP3_HOST").unwrap_or_else(|_| inbucket_smtp_host())
}

fn inbucket_pop3_port() -> u16 {
    std::env::var("INBUCKET_POP3_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(11_100)
}

fn inbucket_http_base_url() -> String {
    std::env::var("INBUCKET_HTTP_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:19000".to_string())
        .trim_end_matches('/')
        .to_string()
}

async fn purge_inbucket_mailbox(client: &reqwest::Client, mailbox: &str) {
    let response = client
        .delete(format!(
            "{}/api/v1/mailbox/{mailbox}",
            inbucket_http_base_url()
        ))
        .send()
        .await
        .expect("purge Inbucket mailbox");
    assert!(
        response.status().is_success(),
        "Inbucket mailbox purge failed: {}",
        response.status()
    );
}

async fn wait_for_inbucket_message(
    client: &reqwest::Client,
    mailbox: &str,
    subject: &str,
) -> InbucketMessageHeader {
    let url = format!(
        "{}/api/v1/mailbox/{mailbox}",
        inbucket_http_base_url()
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let response = client
            .get(&url)
            .send()
            .await
            .expect("list Inbucket mailbox");
        assert!(
            response.status().is_success(),
            "Inbucket mailbox list failed: {}",
            response.status()
        );
        let messages = response
            .json::<Vec<InbucketMessageHeader>>()
            .await
            .expect("decode Inbucket mailbox list");
        if let Some(message) = messages.into_iter().find(|message| message.subject == subject) {
            return message;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "message {subject:?} did not arrive in Inbucket mailbox {mailbox:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn wait_for_empty_inbucket_mailbox(client: &reqwest::Client, mailbox: &str) {
    let url = format!("{}/api/v1/mailbox/{mailbox}", inbucket_http_base_url());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let response = client
            .get(&url)
            .send()
            .await
            .expect("list Inbucket mailbox");
        assert!(
            response.status().is_success(),
            "Inbucket mailbox list failed: {}",
            response.status()
        );
        let messages = response
            .json::<Vec<InbucketMessageHeader>>()
            .await
            .expect("decode Inbucket mailbox list");
        if messages.is_empty() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Inbucket mailbox {mailbox:?} was not emptied by POP3 QUIT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn header_values<'a>(
    headers: &'a std::collections::HashMap<String, Vec<String>>,
    name: &str,
) -> Option<&'a Vec<String>> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, values)| values)
}

#[test]
#[ignore = "requires the Inbucket Docker service; run scripts/test-inbucket-e2e.sh"]
fn inbucket_e2e_smtp_delivery_pop3_retrieval_and_rejection() {
    RUNTIME.block_on(async {
        use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

        let run_id = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after Unix epoch")
                .as_nanos()
        );
        let to_mailbox = format!("rusted-mail-to-{run_id}");
        let cc_mailbox = format!("rusted-mail-cc-{run_id}");
        let bcc_mailbox = format!("rusted-mail-bcc-{run_id}");
        let to = format!("{to_mailbox}@inbucket.test");
        let cc = format!("{cc_mailbox}@inbucket.test");
        let bcc = format!("{bcc_mailbox}@inbucket.test");
        let subject = format!("rusted-mail Inbucket E2E {run_id}");
        let attachment_bytes = b"attachment delivered by rusted-mail\n";

        let http = reqwest::Client::new();
        for mailbox in [&to_mailbox, &cc_mailbox, &bcc_mailbox] {
            purge_inbucket_mailbox(&http, mailbox).await;
        }

        // Start with the same public builders an application uses. Serializing
        // them into the engine DTOs covers the typed API boundary used by
        // ImapSession::send before composing the SMTP envelope and MIME body.
        let public_account = crate::AccountConfig::builder("sender@inbucket.test")
            .credentials(crate::Credentials::password("unused-by-inbucket"))
            .imap(crate::ServerConfig::tls("unused.invalid", 993))
            .smtp(crate::ServerConfig::start_tls(
                inbucket_smtp_host(),
                inbucket_smtp_port(),
            ))
            .build()
            .expect("build typed account");
        let account: AccountConfig = serde_json::from_value(
            serde_json::to_value(public_account).expect("serialize typed account"),
        )
        .expect("decode engine account");

        let public_message = crate::Message::builder()
            .to(&to)
            .cc(&cc)
            .bcc(&bcc)
            .reply_to("replies@inbucket.test")
            .subject(&subject)
            .text("Plain body from rusted-mail")
            .html("<p>HTML body from <strong>rusted-mail</strong></p>")
            .attachment(crate::Attachment::bytes(
                "e2e.txt",
                "text/plain",
                attachment_bytes,
            ))
            .build()
            .expect("build typed message");
        let request: SendRequest = serde_json::from_value(
            serde_json::to_value(public_message).expect("serialize typed message"),
        )
        .expect("decode engine send request");
        let composed = compose_outbound_message(&account, request).expect("compose SMTP message");

        let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            inbucket_smtp_host(),
        )
        .port(inbucket_smtp_port())
        .build();
        let response = transport
            .send_raw(&composed.envelope, &composed.raw)
            .await
            .expect("Inbucket should accept the composed message");
        assert_eq!(response.code().to_string(), "250");

        let delivered = wait_for_inbucket_message(&http, &to_mailbox, &subject).await;
        for mailbox in [&cc_mailbox, &bcc_mailbox] {
            wait_for_inbucket_message(&http, mailbox, &subject).await;
        }

        let detail = http
            .get(format!(
                "{}/api/v1/mailbox/{to_mailbox}/{}",
                inbucket_http_base_url(),
                delivered.id
            ))
            .send()
            .await
            .expect("fetch Inbucket message")
            .error_for_status()
            .expect("Inbucket message detail status")
            .json::<InbucketMessage>()
            .await
            .expect("decode Inbucket message");

        assert!(detail.from.contains("sender@inbucket.test"));
        assert_eq!(detail.subject, subject);
        assert!(detail.to.iter().any(|address| address.contains(&to)));
        assert!(
            header_values(&detail.header, "Cc")
                .is_some_and(|values| values.iter().any(|value| value.contains(&cc)))
        );
        assert!(detail.body.text.contains("Plain body from rusted-mail"));
        assert!(detail.body.html.contains("HTML body from"));
        assert!(
            header_values(&detail.header, "Reply-To")
                .is_some_and(|values| values.iter().any(|value| value.contains("replies@inbucket.test")))
        );
        assert!(
            header_values(&detail.header, "Bcc").is_none(),
            "Bcc recipients must remain envelope-only"
        );

        assert_eq!(detail.attachments.len(), 1);
        let attachment = &detail.attachments[0];
        assert_eq!(attachment.filename, "e2e.txt");
        assert_eq!(attachment.content_type, "text/plain");
        let downloaded = http
            .get(&attachment.download_link)
            .send()
            .await
            .expect("download Inbucket attachment")
            .error_for_status()
            .expect("Inbucket attachment status")
            .bytes()
            .await
            .expect("read Inbucket attachment");
        assert_eq!(downloaded.as_ref(), attachment_bytes);

        let engine = crate::MailEngine::builder()
            .allow_private_network_target(inbucket_pop3_host())
            .allow_port(inbucket_pop3_port())
            .build()
            .await
            .expect("configure the public client for local Inbucket POP3");
        let pop3_account = crate::Pop3AccountConfig::builder(&to)
            .username(&to_mailbox)
            .credentials(crate::Credentials::password("accepted-by-inbucket"))
            .server(crate::Pop3ServerConfig::plain_text(
                inbucket_pop3_host(),
                inbucket_pop3_port(),
            ))
            .build()
            .expect("build typed POP3 account");
        let pop3 = engine
            .connect_pop3(pop3_account)
            .await
            .expect("connect to Inbucket POP3");

        let capabilities = pop3.capabilities().await.expect("read POP3 capabilities");
        assert!(capabilities.user);
        assert!(capabilities.uidl);
        assert!(capabilities.top);
        assert!(!capabilities.starttls);

        let status = pop3.status().await.expect("read POP3 mailbox status");
        assert_eq!(status.message_count, 1);
        assert!(status.total_octets > 0);

        let messages = pop3.list().await.expect("list POP3 messages");
        assert_eq!(messages.len(), 1);
        assert!(messages[0].octets > 0);
        assert!(messages[0].unique_id.as_deref().is_some_and(|id| !id.is_empty()));

        let raw = pop3
            .retrieve_raw(messages[0].sequence_number)
            .await
            .expect("retrieve raw POP3 message");
        assert!(String::from_utf8_lossy(&raw).contains(&subject));

        let message = pop3
            .retrieve(
                messages[0].sequence_number,
                crate::BodyOptions::default().include_raw(true),
            )
            .await
            .expect("retrieve and parse POP3 message");
        assert_eq!(message.info, messages[0]);
        assert_eq!(message.body.uid, messages[0].sequence_number);
        assert_eq!(message.body.subject.as_deref(), Some(subject.as_str()));
        assert!(
            message
                .body
                .text
                .as_deref()
                .is_some_and(|text| text.contains("Plain body from rusted-mail"))
        );
        assert!(
            message
                .body
                .html
                .as_deref()
                .is_some_and(|html| html.contains("HTML body from"))
        );
        assert_eq!(message.body.attachments.len(), 1);
        assert_eq!(
            message.body.attachments[0].filename.as_deref(),
            Some("e2e.txt")
        );
        assert!(message.body.raw.contains(&subject));
        pop3.noop().await.expect("POP3 NOOP");

        pop3.delete(messages[0].sequence_number)
            .await
            .expect("mark POP3 message deleted");
        assert_eq!(
            pop3.status()
                .await
                .expect("status after POP3 deletion mark")
                .message_count,
            0
        );
        pop3.reset().await.expect("reset POP3 deletion marks");
        assert_eq!(
            pop3.status()
                .await
                .expect("status after POP3 reset")
                .message_count,
            1
        );
        pop3.delete(messages[0].sequence_number)
            .await
            .expect("mark POP3 message deleted again");
        pop3.close().await.expect("commit POP3 deletion with QUIT");
        wait_for_empty_inbucket_mailbox(&http, &to_mailbox).await;

        let rejected_request = SendRequest {
            from: None,
            to: vec!["recipient@rejected.test".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            subject: format!("rejected {run_id}"),
            text: Some("Inbucket must reject this envelope".to_string()),
            html: None,
            message_id: None,
            in_reply_to: None,
            references: Vec::new(),
            priority: None,
            headers: Vec::new(),
            attachments: Vec::new(),
            crypto: None,
        };
        let rejected = compose_outbound_message(&account, rejected_request)
            .expect("compose rejected SMTP message");
        let error = transport
            .send_raw(&rejected.envelope, &rejected.raw)
            .await
            .expect_err("Inbucket should reject the configured recipient domain");
        assert!(
            error.to_string().contains("rejected") || error.to_string().contains("550"),
            "unexpected SMTP rejection: {error}"
        );

        for mailbox in [&to_mailbox, &cc_mailbox, &bcc_mailbox] {
            purge_inbucket_mailbox(&http, mailbox).await;
        }
    });
}
