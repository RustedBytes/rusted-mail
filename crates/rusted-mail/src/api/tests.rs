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
