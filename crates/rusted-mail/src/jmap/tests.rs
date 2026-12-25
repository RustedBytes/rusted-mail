use super::*;

#[test]
fn jmap_role_mapping_is_stable() {
    assert!(matches!(role_from_str("inbox").unwrap(), Role::Inbox));
    assert!(matches!(role_from_str("trash").unwrap(), Role::Trash));
    assert_eq!(
        role_to_string(Role::Other("project".to_string())).as_deref(),
        Some("project")
    );
    assert!(matches!(
        role_from_str("bad role"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_email_query_builds_optional_filters() {
    let request: JmapEmailQueryRequest = serde_json::from_str(
        r#"{"inMailbox":"m1","subject":"hello","hasKeyword":"$seen","sort":["SENT_AT"]}"#,
    )
    .unwrap();
    assert!(jmap_email_filter(&request).is_some());
    assert_eq!(jmap_email_sort(&request, false).unwrap().len(), 1);
}

#[test]
fn jmap_import_size_check_uses_decoded_base64_length() {
    let mut config = RuntimeConfig::default();
    config.limits.max_message_bytes = Some(4);
    assert!(ensure_jmap_import_size("YWJjZA==", &config).is_ok());
    let error = ensure_jmap_import_size("YWJjZGU=", &config).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxMessageBytes"));
}

#[test]
fn jmap_config_validation_rejects_invalid_static_fields() {
    let mut config: JmapConfig = serde_json::from_str(
        r#"{
                "url":"https://jmap.example.com/session",
                "credential":{"type":"oAuth","accessToken":"token"},
                "timeoutMs":30000,
                "acceptInvalidCerts":false,
                "trustedHosts":[]
            }"#,
    )
    .unwrap();
    assert!(validate_jmap_config(&config).is_ok());

    config.url = " ".to_string();
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.url = "https://jmap.example.com/session".to_string();
    config.timeout_ms = 0;
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.timeout_ms = 30_000;
    config.url = "http://jmap.example.com/session".to_string();
    assert!(matches!(
        validate_jmap_config(&config),
        Err(MailJniError::InvalidRequest(_))
    ));

    config.url = "https://127.0.0.1/session".to_string();
    // Private-target policy is runtime-dependent and validated asynchronously.
    assert!(validate_jmap_config(&config).is_ok());

    config.url = "https://jmap.example.com/session".to_string();
    config.trusted_hosts = vec!["localhost".to_string()];
    assert!(validate_jmap_config(&config).is_ok());
}

#[test]
fn jmap_empty_object_if_blank_accepts_blank_json() {
    let request: JmapMailboxQueryRequest = empty_object_if_blank("   ").unwrap();
    assert_eq!(request.role, None);
    assert_eq!(request.name, None);
    assert_eq!(request.parent_id, None);
    assert_eq!(request.is_subscribed, None);
    assert!(!request.sort_by_name);

    let error = empty_object_if_blank::<JmapMailboxQueryRequest>("{bad").unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
}

#[test]
fn jmap_mailbox_filter_combines_supported_fields() {
    let request: JmapMailboxQueryRequest = serde_json::from_str(
        r#"{
                "role":"INBOX",
                "name":"Inbox",
                "parentId":"root",
                "isSubscribed":true,
                "sortByName":true
            }"#,
    )
    .unwrap();
    assert!(jmap_mailbox_filter(&request).unwrap().is_some());

    let invalid_role = JmapMailboxQueryRequest {
        role: Some("bad role".to_string()),
        name: None,
        parent_id: None,
        is_subscribed: None,
        sort_by_name: false,
    };
    assert!(matches!(
        jmap_mailbox_filter(&invalid_role),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_email_filter_ignores_blank_values_and_maps_all_sort_variants() {
    let blank_request: JmapEmailQueryRequest =
        serde_json::from_str(r#"{"inMailbox":" ","text":"","from":"\t","sort":[]}"#).unwrap();
    assert!(jmap_email_filter(&blank_request).is_none());
    assert!(jmap_email_sort(&blank_request, false).is_none());

    let full_request: JmapEmailQueryRequest = serde_json::from_str(
        r#"{
                "inMailbox":"m1",
                "text":"project",
                "from":"from@example.com",
                "to":"to@example.com",
                "subject":"status",
                "body":"details",
                "hasKeyword":"$seen",
                "notKeyword":"$draft",
                "hasAttachment":true,
                "after":1,
                "before":2,
                "minSize":3,
                "maxSize":4,
                "sort":["RECEIVED_AT","SENT_AT","FROM","TO","SUBJECT","SIZE"]
            }"#,
    )
    .unwrap();
    assert!(jmap_email_filter(&full_request).is_some());
    assert_eq!(jmap_email_sort(&full_request, false).unwrap().len(), 6);
}

#[test]
fn jmap_role_helpers_default_and_validate_atoms() {
    assert!(matches!(role_from_optional(None).unwrap(), Role::None));
    assert_eq!(
        role_to_string(role_from_str("custom_role").unwrap()).as_deref(),
        Some("custom_role")
    );
    assert!(matches!(
        role_from_str("custom-role"),
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[test]
fn jmap_default_email_properties_cover_required_model_fields() {
    assert_eq!(default_email_properties().len(), 22);
}

#[tokio::test]
async fn jmap_entrypoints_validate_before_session_lookup() {
    assert!(matches!(
        jmap_close_session(-42).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_email(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_get_mailbox(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_create_mailbox(1, r#"{"name":" "}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_rename_mailbox(1, "m1".to_string(), " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_delete_mailbox(1, " ".to_string(), false).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_set_email_keyword(1, "e1".to_string(), " ".to_string(), true).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_set_email_mailboxes(1, "e1".to_string(), r#"{"mailboxIds":[]}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_destroy_email(1, " ".to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn jmap_entrypoints_return_not_found_for_unknown_session() {
    let session_id = -42;
    assert!(matches!(
        jmap_session_info(session_id).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_refresh_session(session_id).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_list_mailboxes(session_id, "{}".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_query_emails(session_id, "{}".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_email(session_id, "email-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_get_mailbox(session_id, "mailbox-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_create_mailbox(session_id, r#"{"name":"Projects"}"#.to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_rename_mailbox(session_id, "mailbox-1".to_string(), "Renamed".to_string()).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_delete_mailbox(session_id, "mailbox-1".to_string(), true).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_import_email(
            session_id,
            r#"{"rawBase64":"SGVsbG8=","mailboxIds":["mailbox-1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_keyword(session_id, "email-1".to_string(), "$seen".to_string(), true).await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_keywords(
            session_id,
            "email-1".to_string(),
            r#"{"keywords":["$seen"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_set_email_mailboxes(
            session_id,
            "email-1".to_string(),
            r#"{"mailboxIds":["mailbox-1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::NotFound)
    ));
    assert!(matches!(
        jmap_destroy_email(session_id, "email-1".to_string()).await,
        Err(MailJniError::NotFound)
    ));
}

#[tokio::test]
async fn jmap_open_and_import_validate_requests_before_network_or_session() {
    let missing_username = r#"{
            "url":"https://jmap.example.com/session",
            "credential":{"type":"password","secret":"secret"},
            "timeoutMs":30000,
            "acceptInvalidCerts":false,
            "trustedHosts":[]
        }"#;
    assert!(matches!(
        jmap_open_session(missing_username.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));

    let accept_invalid_certs = r#"{
            "url":"https://jmap.example.com/session",
            "credential":{"type":"oAuth","accessToken":"token"},
            "timeoutMs":30000,
            "acceptInvalidCerts":true,
            "trustedHosts":[]
        }"#;
    assert!(matches!(
        jmap_open_session(accept_invalid_certs.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));

    assert!(matches!(
        jmap_import_email(1, r#"{"rawBase64":"AAAA","mailboxIds":[]}"#.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(matches!(
        jmap_import_email(
            1,
            r#"{"rawBase64":"not-valid-base64","mailboxIds":["m1"]}"#.to_string()
        )
        .await,
        Err(MailJniError::InvalidRequest(_))
    ));
}

/// TLS server that records requests and answers them with a closure.
mod mock_server {
    use std::sync::{Arc, Mutex};

    use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::internal_jmap_client::client::{Client, Credentials};

    #[derive(Debug, Clone)]
    pub(super) struct Request {
        pub host: String,
        pub path: String,
        pub authorized: bool,
        pub body: Value,
    }

    pub(super) enum Reply {
        Json(Value),
        Redirect(String),
        Status(u16, &'static str, &'static str),
    }

    pub(super) struct MockServer {
        pub port: u16,
        requests: Arc<Mutex<Vec<Request>>>,
    }

    impl MockServer {
        /// Starts a server; the handler receives the request and the server port.
        pub(super) async fn start(
            handler: impl Fn(&Request, u16) -> Reply + Send + Sync + 'static,
        ) -> Self {
            let certified = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                crate::internal_imap::tls::ring_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    certified.signing_key.serialize_der(),
                )),
            )
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let recorded = requests.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        continue;
                    };
                    let mut raw = Vec::new();
                    let request = loop {
                        if let Some(request) = parse(&raw) {
                            break request;
                        }
                        assert_ne!(stream.read_buf(&mut raw).await.unwrap(), 0);
                    };
                    let (status, headers, body) = match handler(&request, port) {
                        Reply::Json(body) => (
                            200,
                            "Content-Type: application/json\r\n".to_string(),
                            body.to_string(),
                        ),
                        Reply::Redirect(to) => (307, format!("Location: {to}\r\n"), String::new()),
                        Reply::Status(status, content_type, body) => (
                            status,
                            format!("Content-Type: {content_type}\r\n"),
                            body.to_string(),
                        ),
                    };
                    recorded.lock().unwrap().push(request);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            Self { port, requests }
        }

        pub(super) fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }

        /// Bodies of the API requests received so far.
        pub(super) fn api_calls(&self) -> Vec<Value> {
            self.requests()
                .into_iter()
                .filter(|request| request.path.starts_with("/api"))
                .map(|request| request.body)
                .collect()
        }

        pub(super) async fn connect(
            &self,
            path: &str,
            trusted_hosts: &[&str],
        ) -> crate::internal_jmap_client::Result<Client> {
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], self.port));
            Client::new()
                .credentials(Credentials::bearer("token"))
                .accept_invalid_certs(true)
                .follow_redirects(trusted_hosts.iter().copied())
                .http_client_builder_customizer(move |builder| {
                    builder
                        .no_proxy()
                        .resolve("a.test", address)
                        .resolve("b.test", address)
                })
                .connect(&format!("https://a.test:{}{path}", self.port))
                .await
        }
    }

    fn parse(raw: &[u8]) -> Option<Request> {
        let end = raw.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
        let head = std::str::from_utf8(&raw[..end]).unwrap();
        let header = |name: &str| {
            head.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name).then(|| value.trim())
            })
        };
        let length = header("content-length").map_or(0, |value| value.parse().unwrap());
        let body = raw.get(end..end + length)?;
        Some(Request {
            host: header("host")?.split(':').next()?.to_string(),
            path: head.split(' ').nth(1)?.to_string(),
            authorized: header("authorization") == Some("Bearer token"),
            body: serde_json::from_slice(body).unwrap_or(Value::Null),
        })
    }

    pub(super) fn session_json(api_url: &str) -> Value {
        json!({
            "capabilities": {
                "urn:ietf:params:jmap:core": {
                    "maxSizeUpload": 1000, "maxConcurrentUpload": 1, "maxSizeRequest": 1000,
                    "maxConcurrentRequests": 1, "maxCallsInRequest": 1, "maxObjectsInGet": 2,
                    "maxObjectsInSet": 2, "collationAlgorithms": []
                },
                "urn:ietf:params:jmap:mail": {}
            },
            "accounts": {"A": {
                "name": "a", "isPersonal": true, "isReadOnly": false,
                "accountCapabilities": {"urn:ietf:params:jmap:mail": {}}
            }},
            "primaryAccounts": {"urn:ietf:params:jmap:mail": "A"},
            "username": "a",
            "apiUrl": api_url,
            "downloadUrl": "/download/{accountId}/{blobId}/{name}?accept={type}",
            "uploadUrl": "/upload/{accountId}/",
            "eventSourceUrl": "/events?types={types}&closeafter={closeafter}&ping={ping}",
            "state": "s"
        })
    }

    /// Wraps a method response the way a JMAP server does.
    pub(super) fn method(name: &str, arguments: &Value) -> Reply {
        Reply::Json(json!({
            "methodResponses": [[name, arguments, "s0"]],
            "sessionState": "s"
        }))
    }
}

use mock_server::{MockServer, Reply, method, session_json};

fn offline_client(session: Value) -> Client {
    Client::from_session_json(session)
}

/// Registers a client as an open session.
fn open_session(client: Client) -> i64 {
    let id = next_random_positive_id(&NEXT_JMAP_SESSION_ID, |_| false);
    JMAP_SESSIONS
        .write()
        .unwrap()
        .insert(id, Arc::new(Mutex::new(client)));
    id
}

fn email_query_json(request: &str) -> Value {
    let client = offline_client(session_json("/api"));
    let call = jmap_email_query(
        &client,
        &serde_json::from_str(request).unwrap(),
        &serde_json::from_str(request).unwrap(),
    );
    serde_json::to_value(&call).unwrap()
}

#[test]
fn jmap_requests_declare_only_the_capabilities_they_need() {
    let client = offline_client(session_json("/api"));
    assert_eq!(
        email_query_json("{}")["using"],
        json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"])
    );
    let mut request = client.build();
    request.get_identity();
    assert_eq!(
        serde_json::to_value(&request).unwrap()["using"][2],
        "urn:ietf:params:jmap:submission"
    );
}

#[test]
fn jmap_removes_set_members_with_null_and_escapes_paths() {
    let client = offline_client(session_json("/api"));
    let mut request = client.build();
    request
        .set_email()
        .update("e1")
        .keyword("$seen", false)
        .keyword("a/b~c", true)
        .mailbox_id("m1", false);
    assert_eq!(
        serde_json::to_value(&request).unwrap()["methodCalls"][0][1]["update"]["e1"],
        json!({"keywords/$seen": null, "keywords/a~1b~0c": true, "mailboxIds/m1": null})
    );
}

#[test]
fn jmap_email_query_supports_descending_order_and_paging() {
    let query = email_query_json(
        r#"{"sort":["RECEIVED_AT"],"descending":true,"position":50,"limit":25,"calculateTotal":true}"#,
    );
    assert_eq!(
        query["methodCalls"][0][1],
        json!({
            "accountId": "A",
            "sort": [{"isAscending": false, "property": "receivedAt"}],
            "position": 50,
            "limit": 25,
            "calculateTotal": true
        })
    );
    // Requests without the options are unchanged.
    assert_eq!(
        email_query_json(r#"{"sort":["RECEIVED_AT"]}"#)["methodCalls"][0][1],
        json!({"accountId": "A", "sort": [{"isAscending": true, "property": "receivedAt"}]})
    );
}

#[test]
fn jmap_typed_email_query_serializes_sort_and_paging() {
    let query = crate::JmapEmailQuery::new()
        .sort([JmapEmailSort::ReceivedAt])
        .descending(true)
        .position(-10)
        .limit(5)
        .calculate_total(true);
    assert_eq!(
        serde_json::to_value(query).unwrap(),
        json!({
            "sort": ["RECEIVED_AT"], "descending": true, "position": -10, "limit": 5,
            "calculateTotal": true
        })
    );
}

#[test]
fn jmap_default_account_is_the_mail_account() {
    let mut session = session_json("/api");
    let contacts = json!({
        "name": "c", "isPersonal": true, "isReadOnly": false,
        "accountCapabilities": {"urn:ietf:params:jmap:contacts": {}}
    });
    session["accounts"]["C"] = contacts;
    session["primaryAccounts"] = json!({
        "urn:ietf:params:jmap:contacts": "C", "urn:ietf:params:jmap:mail": "A"
    });
    for _ in 0..16 {
        assert_eq!(offline_client(session.clone()).default_account_id(), "A");
    }
    // Without a primary mail account, the only mail account is unambiguous.
    session["primaryAccounts"] = json!({"urn:ietf:params:jmap:contacts": "C"});
    assert_eq!(offline_client(session.clone()).default_account_id(), "A");
    session["accounts"]["B"] = session["accounts"]["A"].clone();
    assert_eq!(offline_client(session).default_account_id(), "");
}

#[test]
fn jmap_unknown_error_types_are_preserved() {
    use jmap_client::core::response::{MailboxSetResponse, SingleMethodResponse};

    let response: SingleMethodResponse<MailboxSetResponse> =
        serde_json::from_str(r#"["error",{"type":"vendorError","description":"why"},"s0"]"#)
            .unwrap();
    let SingleMethodResponse::Error((_, error, _)) = response else {
        panic!("expected a method error");
    };
    let error = map_jmap_error(error.into());
    assert!(matches!(&error, MailJniError::Server(message)
        if message.contains("vendorError") && message.contains("why")));

    let mut response: MailboxSetResponse = serde_json::from_value(json!({
        "accountId": "A", "newState": "2",
        "created": {"c0": {"id": "m1"}},
        "notCreated": {"c1": {"type": "vendorSetError"}, "c2": {"type": "invalidSieve"}}
    }))
    .unwrap();
    assert_eq!(response.created("c0").unwrap().id(), Some("m1"));
    let error = response.created("c1").unwrap_err().to_string();
    assert!(error.contains("vendorSetError"));
    let jmap_client::Error::Set(error) = response.created("c2").unwrap_err() else {
        panic!("expected a set error");
    };
    assert_eq!(
        error.type_,
        jmap_client::core::set::SetErrorType::InvalidScript
    );
}

#[tokio::test]
async fn jmap_rejects_access_tokens_that_are_not_header_safe() {
    let config = json!({
        "url": "https://jmap.example.com",
        "credential": {"type": "oAuth", "accessToken": "abc\n"}
    });
    assert!(matches!(
        jmap_open_session(config.to_string()).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    assert!(
        Client::new()
            .credentials(Credentials::bearer("abc\n"))
            .connect("https://jmap.example.com")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn jmap_discovery_follows_same_origin_and_trusted_redirects() {
    let server = MockServer::start(|request, port| match request.path.as_str() {
        "/.well-known/jmap" => Reply::Redirect("/session".to_string()),
        "/elsewhere" => Reply::Redirect(format!("https://b.test:{port}/session")),
        "/insecure" => Reply::Redirect(format!("http://a.test:{port}/session")),
        "/loop" => Reply::Redirect("/loop".to_string()),
        "/session" => Reply::Json(session_json("/api")),
        _ => Reply::Status(404, "text/plain", ""),
    })
    .await;

    // Base URLs use the well-known path; any other path is the session resource.
    for path in ["", "/", "/.well-known/jmap", "/session"] {
        let client = server.connect(path, &[]).await.unwrap();
        assert_eq!(client.default_account_id(), "A");
    }

    server.connect("/elsewhere", &["b.test"]).await.unwrap();
    let last = server.requests().pop().unwrap();
    assert_eq!(last.host, "b.test");
    assert!(last.authorized);

    let before = server.requests().len();
    assert!(server.connect("/elsewhere", &[]).await.is_err());
    assert!(server.connect("/insecure", &["a.test"]).await.is_err());
    assert_eq!(server.requests().len(), before + 2);
    assert!(server.connect("/loop", &[]).await.is_err());
}

#[tokio::test]
async fn jmap_refresh_switches_request_urls() {
    let fetches = std::sync::atomic::AtomicUsize::new(0);
    let server = MockServer::start(move |request, _| match request.path.as_str() {
        "/.well-known/jmap" => {
            let count = fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Reply::Json(session_json(&format!("/api/v{}", count + 1)))
        }
        _ => method(
            "Email/set",
            &json!({"accountId": "A", "newState": "2", "destroyed": ["e1"]}),
        ),
    })
    .await;
    let mut client = server.connect("", &[]).await.unwrap();
    client.email_destroy("e1").await.unwrap();
    let fetched = client.fetch_session().await.unwrap();
    client.install_session(fetched);
    client.email_destroy("e1").await.unwrap();
    let paths: Vec<_> = server.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/.well-known/jmap",
            "/api/v1",
            "/.well-known/jmap",
            "/api/v2"
        ]
    );
}

#[tokio::test]
async fn jmap_rejects_insecure_or_private_session_endpoints() {
    let server = MockServer::start(|request, _| {
        Reply::Json(session_json(match request.path.as_str() {
            "/insecure" => "http://a.test/api",
            _ => "https://169.254.169.254/api",
        }))
    })
    .await;
    assert!(server.connect("/insecure", &[]).await.is_err());

    let runtime = RuntimeConfig::default();
    for host in ["169.254.169.254", "::1"] {
        assert!(matches!(
            validate_jmap_endpoint_hosts(&[host.to_string()], &runtime).await,
            Err(MailJniError::InvalidRequest(_))
        ));
    }

    // Refreshing refuses the endpoint and nothing is sent to it.
    let client = server.connect("/private", &[]).await.unwrap();
    assert_eq!(client.endpoint_hosts(), ["169.254.169.254", "a.test"]);
    let id = open_session(client);
    assert!(matches!(
        jmap_refresh_session(id).await,
        Err(MailJniError::InvalidRequest(_))
    ));
    jmap_close_session(id).await.unwrap();
    assert!(server.api_calls().is_empty());
}

#[tokio::test]
async fn jmap_problem_details_ignore_content_type_parameters() {
    let server = MockServer::start(|_, _| {
        Reply::Status(
            400,
            "application/problem+json; charset=utf-8",
            r#"{"type":"urn:ietf:params:jmap:error:limit","detail":"slow down"}"#,
        )
    })
    .await;
    let error = server.connect("", &[]).await.err().unwrap();
    assert!(error.to_string().contains("slow down"));
}

#[tokio::test]
async fn jmap_list_mailboxes_batches_gets_and_follows_query_limits() {
    let server = MockServer::start(|request, _| {
        if request.path == "/.well-known/jmap" {
            return Reply::Json(session_json("/api"));
        }
        let arguments = &request.body["methodCalls"][0][1];
        if request.body["methodCalls"][0][0] == "Mailbox/query" {
            let all = ["m1", "m2", "m3", "m4", "m5"];
            let start = usize::try_from(arguments["position"].as_u64().unwrap_or(0)).unwrap();
            let end = (start + 3).min(all.len());
            return method(
                "Mailbox/query",
                &json!({
                    "accountId": "A", "queryState": "q", "canCalculateChanges": false,
                    "position": start, "limit": 3, "ids": all[start..end]
                }),
            );
        }
        // Answer in reverse order, and as if m2 was deleted in the meantime.
        let list: Vec<_> = arguments["ids"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .filter(|id| **id != "m2")
            .map(|id| json!({"id": id, "name": id}))
            .collect();
        method(
            "Mailbox/get",
            &json!({"accountId": "A", "state": "s", "list": list, "notFound": []}),
        )
    })
    .await;
    let id = open_session(server.connect("", &[]).await.unwrap());
    let mailboxes = jmap_list_mailboxes(id, String::new()).await.unwrap();
    let ids: Vec<_> = mailboxes
        .iter()
        .map(|mailbox| mailbox.id.as_str())
        .collect();
    assert_eq!(ids, ["m1", "m3", "m4", "m5"]);
    // Two query pages, then ceil(5 / maxObjectsInGet) gets.
    assert_eq!(server.api_calls().len(), 2 + 3);
    jmap_close_session(id).await.unwrap();
}

#[tokio::test]
async fn jmap_mutations_complete_partial_server_objects() {
    let server = MockServer::start(|request, _| match request.path.as_str() {
        "/.well-known/jmap" => Reply::Json(session_json("/api")),
        "/upload/A/" => Reply::Json(json!({
            "accountId": "A", "blobId": "b1", "type": "message/rfc822", "size": 5
        })),
        _ => match request.body["methodCalls"][0][0].as_str().unwrap() {
            "Email/import" => method(
                "Email/import",
                &json!({"accountId": "A", "newState": "2", "created": {
                    "i0": {"id": "e1", "blobId": "b1", "threadId": "t1", "size": 5}
                }}),
            ),
            name => method(
                name,
                &json!({
                    "accountId": "A", "newState": "2",
                    "created": {"c0": {"id": "m1"}},
                    "updated": {"m1": {}, "e1": {"size": 7}}
                }),
            ),
        },
    })
    .await;
    let id = open_session(server.connect("", &[]).await.unwrap());

    let created = jmap_create_mailbox(
        id,
        r#"{"name":"Projects","parentId":"p1","role":"ARCHIVE"}"#.to_string(),
    )
    .await
    .unwrap();
    assert_eq!(created.id, "m1");
    assert_eq!(created.name.as_deref(), Some("Projects"));
    assert_eq!(created.parent_id.as_deref(), Some("p1"));
    assert_eq!(created.role.as_deref(), Some("ARCHIVE"));

    let renamed = jmap_rename_mailbox(id, "m1".to_string(), "New".to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (renamed.id.as_str(), renamed.name.as_deref()),
        ("m1", Some("New"))
    );

    let imported = jmap_import_email(
        id,
        r#"{"rawBase64":"SGVsbG8=","mailboxIds":["m1"],"keywords":["$seen"],"receivedAt":7}"#
            .to_string(),
    )
    .await
    .unwrap();
    assert_eq!(imported.id, "e1");
    assert_eq!(imported.mailbox_ids, ["m1"]);
    assert_eq!(imported.keywords, ["$seen"]);
    assert_eq!(imported.received_at, Some(7));

    let email = "e1".to_string();
    let updated = jmap_set_email_keyword(id, email.clone(), "$seen".to_string(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((updated.id.as_str(), updated.size), ("e1", 7));
    let updated = jmap_set_email_keywords(id, email.clone(), r#"{"keywords":["x"]}"#.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (updated.id.as_str(), updated.keywords),
        ("e1", vec!["x".to_string()])
    );
    let updated = jmap_set_email_mailboxes(id, email, r#"{"mailboxIds":["m2"]}"#.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (updated.id.as_str(), updated.mailbox_ids),
        ("e1", vec!["m2".to_string()])
    );
    jmap_close_session(id).await.unwrap();
}

#[test]
fn http_unauthorized_is_an_authentication_error() {
    let problem: jmap_client::core::error::ProblemDetails =
        serde_json::from_str(r#"{"type":"about:blank","status":401}"#).unwrap();
    for error in [
        jmap_client::Error::Server("401 Unauthorized".to_string()),
        jmap_client::Error::Problem(Box::new(problem)),
    ] {
        assert!(matches!(map_jmap_error(error), MailJniError::Auth(_)));
    }
    assert!(matches!(
        map_jmap_error(jmap_client::Error::Server("403 Forbidden".to_string())),
        MailJniError::Server(_)
    ));
}
