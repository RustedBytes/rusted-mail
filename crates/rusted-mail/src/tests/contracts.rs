// contracts tests.

#[test]
fn imap_error_mapping_is_stable() {
    let unsupported = map_imap_error(ClientError::UnsupportedCapability("MOVE"));
    assert!(matches!(unsupported, MailJniError::UnsupportedAuth(_)));

    let auth = map_imap_error(ClientError::CommandFailed("LOGIN failed".to_string()));
    assert!(matches!(auth, MailJniError::Auth(_)));

    let timeout = map_imap_error(ClientError::Timeout);
    assert!(matches!(timeout, MailJniError::Network(_)));

    let closed = map_imap_error(ClientError::ConnectionClosed);
    assert!(matches!(closed, MailJniError::Network(_)));
}

#[test]
fn reconnectable_imap_error_classification_is_stable() {
    assert!(is_reconnectable_imap_error(&ClientError::Timeout));
    assert!(is_reconnectable_imap_error(&ClientError::ConnectionClosed));
    assert!(is_reconnectable_imap_error(&ClientError::Io(
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe")
    )));
    assert!(!is_reconnectable_imap_error(
        &ClientError::UnsupportedCapability("MOVE")
    ));
    assert!(!is_reconnectable_imap_error(&ClientError::CommandFailed(
        "NO".to_string()
    )));
}

#[test]
fn public_error_codes_match_error_variants() {
    assert_eq!(MailJniError::NotFound.public().code, ErrorCode::NotFound);
    assert_eq!(MailJniError::Cancelled.public().code, ErrorCode::Cancelled);
    assert_eq!(
        MailJniError::UnsupportedAuth("x".to_string()).public().code,
        ErrorCode::UnsupportedAuth
    );
}

#[test]
fn kotlin_native_declarations_match_rust_jni_exports() {
    let rust_exports = rust_mail_native_exports();
    let kotlin_declarations = kotlin_mail_native_declarations();

    let missing_in_rust: Vec<_> = kotlin_declarations
        .difference(&rust_exports)
        .cloned()
        .collect();
    let missing_in_kotlin: Vec<_> = rust_exports
        .difference(&kotlin_declarations)
        .cloned()
        .collect();

    assert!(
        missing_in_rust.is_empty(),
        "Kotlin native methods missing Rust JNI exports: {missing_in_rust:?}"
    );
    assert!(
        missing_in_kotlin.is_empty(),
        "Rust JNI exports missing Kotlin native declarations: {missing_in_kotlin:?}"
    );
}

#[test]
fn kotlin_wire_enums_match_rust_json_values() {
    assert_kotlin_enum_variants(
        "MailErrorCode",
        &[
            "NETWORK",
            "TLS",
            "AUTH",
            "UNSUPPORTED_AUTH",
            "CRYPTO",
            "INVALID_REQUEST",
            "NOT_FOUND",
            "CANCELLED",
            "SERVER",
            "INTERNAL",
        ],
    );
    assert_kotlin_enum_variants(
        "SpecialUse",
        &["INBOX", "SENT", "DRAFTS", "TRASH", "ARCHIVE", "JUNK"],
    );
    assert_kotlin_enum_variants(
        "MailboxChangeKind",
        &["EXISTS", "EXPUNGE", "FETCH", "RECENT", "OTHER"],
    );
    assert_kotlin_enum_variants(
        "SortCriterion",
        &["ARRIVAL", "CC", "DATE", "FROM", "SIZE", "SUBJECT", "TO"],
    );
    assert_kotlin_enum_variants(
        "ThreadAlgorithm",
        &["ORDERED_SUBJECT", "REFERENCES", "REFS"],
    );
    assert_kotlin_enum_variants("MessagePriority", &["HIGH", "NORMAL", "LOW"]);
    assert_kotlin_enum_variants(
        "OfflineOperationKind",
        &["MARK_READ", "FLAG", "MOVE", "DELETE", "SAVE_DRAFT", "SEND"],
    );
    assert_kotlin_enum_variants(
        "OfflineOperationStatus",
        &["PENDING", "APPLIED", "CONFLICTED", "FAILED"],
    );
    assert_kotlin_enum_variants("CryptoProtocol", &["SMIME", "OPENPGP"]);
    assert_kotlin_enum_variants(
        "OutboundCryptoMode",
        &["SIGN", "ENCRYPT", "SIGN_AND_ENCRYPT"],
    );
    assert_kotlin_enum_variants("CryptoKeyFormat", &["PEM", "DER_BASE64", "ARMORED"]);
    assert_kotlin_enum_variants(
        "CryptoSignatureStatus",
        &[
            "NOT_SIGNED",
            "VALID",
            "INVALID",
            "UNKNOWN_KEY",
            "UNSUPPORTED",
        ],
    );
    assert_kotlin_enum_variants(
        "CryptoTrustStatus",
        &[
            "NOT_SIGNED",
            "TRUSTED",
            "UNTRUSTED",
            "REJECTED",
            "UNKNOWN",
            "UNVERIFIED",
        ],
    );
    assert_kotlin_enum_variants(
        "CryptoPolicyStatus",
        &["NOT_CONFIGURED", "SATISFIED", "FAILED"],
    );
}

#[test]
fn positive_id_allocator_recovers_from_wraparound_and_bad_state() {
    let counter = AtomicI64::new(i64::MAX);
    assert_eq!(next_positive_id(&counter), i64::MAX);
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    assert_eq!(next_positive_id(&counter), 1);
    assert_eq!(counter.load(Ordering::Relaxed), 2);

    counter.store(0, Ordering::Relaxed);
    assert_eq!(next_positive_id(&counter), 1);
    assert_eq!(counter.load(Ordering::Relaxed), 2);

    counter.store(-42, Ordering::Relaxed);
    assert_eq!(next_positive_id(&counter), 1);
    assert_eq!(counter.load(Ordering::Relaxed), 2);
}

fn rust_mail_native_exports() -> BTreeSet<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rusted-mail-jni/src");
    let mut source = String::new();
    collect_rust_sources(&path, &mut source);
    source
        .lines()
        .filter_map(|line| line.split("Java_dev_mailjni_MailNative_").nth(1))
        .filter_map(|suffix| {
            let name: String = suffix
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

fn collect_rust_sources(path: &std::path::Path, source: &mut String) {
    for entry in fs::read_dir(path).expect("read rusted-mail-jni sources") {
        let path = entry.expect("read source entry").path();
        if path.is_dir() {
            collect_rust_sources(&path, source);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            source.push_str(&fs::read_to_string(&path).expect("read Rust JNI source"));
            source.push('\n');
        }
    }
}

fn kotlin_mail_native_declarations() -> BTreeSet<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../android/src/main/java/dev/mailjni/MailNative.kt"
    );
    let source = fs::read_to_string(path).expect("read MailNative.kt");
    source
        .lines()
        .filter_map(|line| line.split("external fun ").nth(1))
        .filter_map(|suffix| {
            let name: String = suffix
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

fn assert_kotlin_enum_variants(enum_name: &str, expected: &[&str]) {
    let actual = kotlin_enum_variants(enum_name);
    let expected: BTreeSet<_> = expected.iter().map(std::string::ToString::to_string).collect();
    assert_eq!(actual, expected, "Kotlin enum {enum_name} drifted");
}

fn kotlin_enum_variants(enum_name: &str) -> BTreeSet<String> {
    let source = kotlin_model_sources();
    let start = format!("enum class {enum_name}");
    let mut in_enum = false;
    let mut variants = BTreeSet::new();

    for line in source.lines() {
        let trimmed = line.trim();
        if !in_enum {
            if trimmed.starts_with(&start) {
                in_enum = true;
            }
            continue;
        }
        if trimmed.starts_with('}') {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('{') {
            continue;
        }
        let name: String = trimmed
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if !name.is_empty() {
            variants.insert(name);
        }
    }

    assert!(!variants.is_empty(), "Kotlin enum {enum_name} not found");
    variants
}

fn kotlin_model_sources() -> String {
    [
        "RuntimeAccountModels.kt",
        "JmapModels.kt",
        "ImapMessageModels.kt",
        "SendCryptoModels.kt",
        "LoggingErrorModels.kt",
    ]
    .into_iter()
    .map(|file| {
        let path = format!(
            "{}/../../android/src/main/java/dev/mailjni/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {file}: {error}"))
    })
    .collect::<Vec<_>>()
    .join("\n")
}

fn local_store_test_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "mail-jni-local-store-{}-{name}.json",
        std::process::id()
    ))
}

fn remove_turso_files(path: &std::path::Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.to_string_lossy()));
    let _ = fs::remove_file(format!("{}-shm", path.to_string_lossy()));
    let _ = fs::remove_file(format!("{}-tshm", path.to_string_lossy()));
}

async fn read_imap_command(server: &mut DuplexStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = server.read(&mut byte).await.unwrap();
        assert_ne!(
            read, 0,
            "scripted IMAP client closed before sending command"
        );
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
}

fn imap_tag(command: &str) -> String {
    command
        .split_whitespace()
        .next()
        .expect("tagged IMAP command")
        .to_string()
}

async fn write_imap_tagged_ok(server: &mut DuplexStream, tag: &str, response_code: Option<&str>) {
    let response = match response_code {
        Some(response_code) => format!("{tag} OK {response_code} completed\r\n"),
        None => format!("{tag} OK completed\r\n"),
    };
    server.write_all(response.as_bytes()).await.unwrap();
}

#[cfg(feature = "maik-integration")]
async fn test_smtp_server() -> TestSmtpServer {
    TestSmtpServer::start().await
}

#[cfg(feature = "maik-integration")]
fn test_smtp_transport(server: &TestSmtpServer) -> AsyncSmtpTransport<Tokio1Executor> {
    AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server.host().clone())
        .port(server.port())
        .credentials(SmtpCredentials::new(
            "user@domain.tld".to_string(),
            "maik-password".to_string(),
        ))
        .authentication(vec![Mechanism::Plain, Mechanism::Login])
        .build()
}

#[cfg(feature = "maik-integration")]
fn test_smtp_envelope<const N: usize>(recipients: [&str; N]) -> Envelope {
    Envelope::new(
        Some("user@domain.tld".parse().unwrap()),
        recipients
            .into_iter()
            .map(|recipient| recipient.parse().unwrap())
            .collect(),
    )
    .unwrap()
}

#[cfg(feature = "maik-integration")]
fn test_smtp_account() -> AccountConfig {
    AccountConfig {
        email: "user@domain.tld".to_string(),
        username: "user@domain.tld".to_string(),
        credential: Credential::Password {
            secret: "maik-password".to_string(),
        },
        imap: ServerConfig {
            host: "imap.domain.tld".to_string(),
            port: 993,
            tls: TlsMode::Tls,
            timeout_ms: default_timeout_ms(),
        },
        smtp: None,
    }
}

#[cfg(feature = "maik-integration")]
#[derive(Clone)]
struct TestSmtpServer {
    addr: SocketAddr,
    messages: Arc<StdMutex<Vec<TestSmtpMessage>>>,
}

#[cfg(feature = "maik-integration")]
impl TestSmtpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let messages = Arc::new(StdMutex::new(Vec::new()));
        let tls_acceptor = smtp_tls_acceptor();
        let server = Self {
            addr,
            messages: Arc::clone(&messages),
        };
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let messages = Arc::clone(&messages);
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let _ = handle_smtp_connection(stream, messages, tls_acceptor).await;
                });
            }
        });
        server
    }

    fn host(&self) -> String {
        self.addr.ip().to_string()
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn assert_message(&self, sender: &str, recipients: &[&str], body: &str) {
        let messages = self.messages.lock().unwrap();
        assert_eq!(messages.len(), 1, "expected one SMTP message: {messages:?}");
        let message = &messages[0];
        assert_eq!(message.sender, sender);
        assert_eq!(
            message.recipients,
            recipients
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
        );
        assert_eq!(message.body, body);
    }
}

#[cfg(feature = "maik-integration")]
#[derive(Debug, Clone)]
struct TestSmtpMessage {
    sender: String,
    recipients: Vec<String>,
    body: String,
}

#[cfg(feature = "maik-integration")]
#[derive(Default)]
struct TestSmtpSession {
    authenticated: bool,
    sender: Option<String>,
    recipients: Vec<String>,
}

#[cfg(feature = "maik-integration")]
fn smtp_tls_acceptor() -> TlsAcceptor {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let _ = provider.clone().install_default();
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let cert_chain = vec![cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let config = RustlsServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

#[cfg(feature = "maik-integration")]
async fn handle_smtp_connection(
    stream: TcpStream,
    messages: Arc<StdMutex<Vec<TestSmtpMessage>>>,
    tls_acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    write_smtp_response(&mut reader, "220 mail-jni-test ESMTP ready\r\n").await?;
    let mut session = TestSmtpSession::default();
    if handle_smtp_commands(&mut reader, &mut session, &messages, true).await? {
        let stream = reader.into_inner();
        let tls_stream = tls_acceptor.accept(stream).await?;
        let mut reader = BufReader::new(tls_stream);
        handle_smtp_commands(&mut reader, &mut session, &messages, false).await?;
    }
    Ok(())
}

#[cfg(feature = "maik-integration")]
async fn handle_smtp_commands<S>(
    reader: &mut BufReader<S>,
    session: &mut TestSmtpSession,
    messages: &Arc<StdMutex<Vec<TestSmtpMessage>>>,
    allow_starttls: bool,
) -> std::io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(line) = read_smtp_line(reader).await? else {
            return Ok(false);
        };
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            write_smtp_capabilities(reader, allow_starttls).await?;
        } else if upper == "STARTTLS" && allow_starttls {
            write_smtp_response(reader, "220 Ready to start TLS\r\n").await?;
            return Ok(true);
        } else if upper.starts_with("AUTH PLAIN") {
            handle_auth_plain(reader, session, &line).await?;
        } else if upper.starts_with("AUTH LOGIN") {
            handle_auth_login(reader, session, &line).await?;
        } else if upper.starts_with("MAIL FROM:") {
            session.sender = smtp_address_arg(&line);
            session.recipients.clear();
            write_smtp_response(reader, "250 sender ok\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if let Some(recipient) = smtp_address_arg(&line) {
                session.recipients.push(recipient);
            }
            write_smtp_response(reader, "250 recipient ok\r\n").await?;
        } else if upper == "DATA" {
            receive_smtp_data(reader, session, messages).await?;
        } else if upper == "RSET" {
            *session = TestSmtpSession::default();
            write_smtp_response(reader, "250 reset ok\r\n").await?;
        } else if upper == "QUIT" {
            write_smtp_response(reader, "221 bye\r\n").await?;
            return Ok(false);
        } else {
            write_smtp_response(reader, "250 ok\r\n").await?;
        }
    }
}

#[cfg(feature = "maik-integration")]
async fn write_smtp_capabilities<S>(
    reader: &mut BufReader<S>,
    allow_starttls: bool,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let response = if allow_starttls {
        "250-mail-jni-test\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n"
    } else {
        "250-mail-jni-test\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n"
    };
    write_smtp_response(reader, response).await
}

#[cfg(feature = "maik-integration")]
async fn handle_auth_plain<S>(
    reader: &mut BufReader<S>,
    session: &mut TestSmtpSession,
    line: &str,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let encoded = line.split_whitespace().nth(2).unwrap_or("");
    let valid = decode_auth_plain(encoded).is_some_and(|(username, password)| {
        username == "user@domain.tld" && password == "maik-password"
    });
    session.authenticated = valid;
    write_smtp_auth_result(reader, valid).await
}

#[cfg(feature = "maik-integration")]
async fn handle_auth_login<S>(
    reader: &mut BufReader<S>,
    session: &mut TestSmtpSession,
    line: &str,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let username = if let Some(encoded) = line.split_whitespace().nth(2) { decode_smtp_base64(encoded) } else {
        write_smtp_response(reader, "334 VXNlcm5hbWU6\r\n").await?;
        read_smtp_line(reader)
            .await?
            .and_then(|value| decode_smtp_base64(&value))
    };
    write_smtp_response(reader, "334 UGFzc3dvcmQ6\r\n").await?;
    let password = read_smtp_line(reader)
        .await?
        .and_then(|value| decode_smtp_base64(&value));
    let valid = username.as_deref() == Some("user@domain.tld")
        && password.as_deref() == Some("maik-password");
    session.authenticated = valid;
    write_smtp_auth_result(reader, valid).await
}

#[cfg(feature = "maik-integration")]
async fn write_smtp_auth_result<S>(reader: &mut BufReader<S>, valid: bool) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if valid {
        write_smtp_response(reader, "235 authentication ok\r\n").await
    } else {
        write_smtp_response(reader, "535 authentication failed\r\n").await
    }
}

#[cfg(feature = "maik-integration")]
async fn receive_smtp_data<S>(
    reader: &mut BufReader<S>,
    session: &TestSmtpSession,
    messages: &Arc<StdMutex<Vec<TestSmtpMessage>>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_smtp_response(reader, "354 end with <CRLF>.<CRLF>\r\n").await?;
    let mut lines = Vec::new();
    while let Some(line) = read_smtp_line(reader).await? {
        if line == "." {
            break;
        }
        lines.push(line.strip_prefix('.').unwrap_or(&line).to_string());
    }
    messages.lock().unwrap().push(TestSmtpMessage {
        sender: session.sender.clone().unwrap_or_default(),
        recipients: session.recipients.clone(),
        body: lines.join("\r\n"),
    });
    write_smtp_response(reader, "250 message accepted\r\n").await
}

#[cfg(feature = "maik-integration")]
async fn read_smtp_line<R>(reader: &mut R) -> std::io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

#[cfg(feature = "maik-integration")]
async fn write_smtp_response<S>(reader: &mut BufReader<S>, response: &str) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    reader.get_mut().write_all(response.as_bytes()).await?;
    reader.get_mut().flush().await
}

#[cfg(feature = "maik-integration")]
fn smtp_address_arg(line: &str) -> Option<String> {
    let start = line.find('<')?;
    let end = line[start + 1..].find('>')?;
    Some(line[start + 1..start + 1 + end].to_string())
}

#[cfg(feature = "maik-integration")]
fn decode_auth_plain(encoded: &str) -> Option<(String, String)> {
    let decoded = decode_smtp_base64(encoded)?;
    let mut parts = decoded.split('\0');
    let _authzid = parts.next()?;
    Some((parts.next()?.to_string(), parts.next()?.to_string()))
}

#[cfg(feature = "maik-integration")]
fn decode_smtp_base64(encoded: &str) -> Option<String> {
    let bytes = base64::prelude::BASE64_STANDARD.decode(encoded).ok()?;
    String::from_utf8(bytes).ok()
}

fn password() -> Credential {
    Credential::Password {
        secret: "secret".to_string(),
    }
}

fn account_with_credential(credential: Credential) -> AccountConfig {
    AccountConfig {
        email: "me@example.com".to_string(),
        username: "me@example.com".to_string(),
        credential,
        imap: ServerConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls: TlsMode::Tls,
            timeout_ms: default_timeout_ms(),
        },
        smtp: None,
    }
}
