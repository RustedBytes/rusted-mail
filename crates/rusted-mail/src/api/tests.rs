//! Tests for the typed public API.

use super::*;

#[test]
fn account_builder_produces_the_bridge_schema_without_exposing_secrets_in_debug() {
    let account = AccountConfig::builder("alice@example.com")
        .credentials(Credentials::password("top-secret"))
        .imap(ServerConfig::tls("imap.example.com", 993))
        .smtp(ServerConfig::start_tls("smtp.example.com", 587))
        .build()
        .unwrap();

    let json = to_json(&account).unwrap();
    assert!(json.contains(r#""type":"password""#));
    assert!(json.contains(r#""secret":"top-secret""#));
    assert!(!format!("{account:?}").contains("top-secret"));
    serde_json::from_str::<crate::models::AccountConfig>(&json).unwrap();
}

#[test]
fn message_builder_requires_recipients_and_a_body() {
    assert!(
        Message::builder()
            .subject("hello")
            .text("body")
            .build()
            .is_err()
    );
    assert!(
        Message::builder()
            .to("bob@example.com")
            .subject("hello")
            .build()
            .is_err()
    );
    let message = Message::builder()
        .to("bob@example.com")
        .subject("hello")
        .text("body")
        .build()
        .unwrap();
    serde_json::from_str::<crate::models::SendRequest>(&to_json(&message).unwrap()).unwrap();
}

#[test]
fn request_helpers_serialize_with_the_existing_camel_case_contract() {
    let fetch = FetchOptions::new("42:84")
        .mailbox("Archive")
        .limit(25)
        .include_preview(false);
    let value: serde_json::Value = serde_json::from_str(&to_json(&fetch).unwrap()).unwrap();
    assert_eq!(value["uidSet"], "42:84");
    assert_eq!(value["includePreview"], false);
    serde_json::from_value::<crate::models::FetchQuery>(value).unwrap();

    let attachment = Attachment::bytes("hello.txt", "text/plain", b"hello");
    assert!(!format!("{attachment:?}").contains("aGVsbG8="));
}

#[test]
fn pop3_account_builder_validates_password_transport_and_redacts_secret() {
    let account = Pop3AccountConfig::builder("alice@example.com")
        .username("alice")
        .credentials(Credentials::password("pop3-secret"))
        .server(Pop3ServerConfig::tls("pop.example.com", 995))
        .build()
        .unwrap();

    assert_eq!(account.email(), "alice@example.com");
    assert_eq!(account.username(), "alice");
    assert_eq!(account.server().host(), "pop.example.com");
    assert_eq!(account.server().port(), 995);
    assert_eq!(account.server().tls_mode(), Pop3TlsMode::Tls);
    assert!(!format!("{account:?}").contains("pop3-secret"));

    let oauth = Pop3AccountConfig::builder("alice@example.com")
        .credentials(Credentials::oauth("bearer-secret"))
        .server(Pop3ServerConfig::start_tls("pop.example.com", 110))
        .build();
    assert!(matches!(oauth, Err(Error::UnsupportedAuth(_))));

    let invalid_port = Pop3AccountConfig::builder("alice@example.com")
        .credentials(Credentials::password("secret"))
        .server(Pop3ServerConfig::plain_text("localhost", 0))
        .build();
    assert!(matches!(invalid_port, Err(Error::InvalidRequest(_))));
}

#[tokio::test]
async fn engine_builder_validates_additional_trust_roots() {
    let error = MailEngine::builder()
        .add_trusted_root_certificate_der(b"not a DER certificate")
        .build()
        .await
        .expect_err("invalid DER trust roots must be rejected");

    assert!(matches!(error, Error::InvalidRequest(_)));
    assert!(error.to_string().contains("invalid DER certificate"));
}
