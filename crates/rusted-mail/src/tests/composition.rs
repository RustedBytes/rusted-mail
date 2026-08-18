// composition tests.

#[test]
fn build_message_supports_plain_text() {
    let request = SendRequest {
        from: None,
        to: vec!["You <you@example.com>".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("Plain body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: None,
    };
    let message = build_message(&account_with_credential(password()), request).unwrap();
    let formatted = String::from_utf8(message.formatted()).unwrap();
    assert!(formatted.contains("Subject: Hello"));
    assert!(formatted.contains("Plain body"));
}

#[test]
fn compose_outbound_message_fails_closed_for_requested_crypto() {
    let request = SendRequest {
        from: None,
        to: vec!["You <you@example.com>".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("Plain body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::Sign,
            signer: Some(CryptoSigner {
                public_material: None,
                private_material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----".to_string(),
                    passphrase: None,
                },
            }),
            recipients: Vec::new(),
            detached_signature: false,
        }),
    };
    let error =
        compose_outbound_message(&account_with_credential(password()), request).unwrap_err();
    assert!(matches!(error, MailJniError::Crypto(_)));
}

#[cfg(feature = "crypto-smime")]
#[test]
fn compose_send_and_save_reuses_byte_identical_protected_mime() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["sender.example".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "sender.example");
    params.distinguished_name = dn;
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_material = CryptoKeyMaterial {
        format: CryptoKeyFormat::Pem,
        value: cert.pem(),
        passphrase: None,
    };
    let private_material = CryptoKeyMaterial {
        format: CryptoKeyFormat::Pem,
        value: key_pair.serialize_pem(),
        passphrase: None,
    };
    let request = SendRequest {
        from: None,
        to: vec!["You <you@example.com>".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Protected copy".to_string(),
        text: Some("Protected body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode: OutboundCryptoMode::Sign,
            signer: Some(CryptoSigner {
                public_material: Some(cert_material.clone()),
                private_material,
            }),
            recipients: vec![crate::models::CryptoRecipient {
                material: cert_material,
            }],
            detached_signature: false,
        }),
    };

    let prepared =
        crate::mail::compose_send_and_save_message(&account_with_credential(password()), request)
            .unwrap();

    assert_eq!(prepared.composed.raw, prepared.append_raw);
    assert!(prepared.composed.crypto.signed);
    assert!(!prepared.composed.crypto.encrypted);
    let raw = String::from_utf8(prepared.append_raw).unwrap();
    assert!(raw.contains("Content-Type: application/pkcs7-mime"));
    assert!(raw.contains("smime-type=signed-data"));
}

#[test]
fn build_message_supports_html_and_attachment() {
    let request = SendRequest {
        from: Some("Sender <me@example.com>".to_string()),
        to: vec!["you@example.com".to_string()],
        cc: vec!["copy@example.com".to_string()],
        bcc: vec!["hidden@example.com".to_string()],
        reply_to: vec!["reply@example.com".to_string()],
        subject: "Report".to_string(),
        text: Some("Plain report".to_string()),
        html: Some("<p>HTML report</p>".to_string()),
        message_id: Some("<report@example.com>".to_string()),
        in_reply_to: Some("<previous@example.com>".to_string()),
        references: vec![
            "<root@example.com>".to_string(),
            "<previous@example.com>".to_string(),
        ],
        priority: Some(crate::models::MessagePriority::High),
        headers: vec![crate::models::HeaderEntry {
            name: "X-Campaign".to_string(),
            value: "quarterly".to_string(),
        }],
        attachments: vec![
            Attachment {
                filename: "report.txt".to_string(),
                content_type: "text/plain".to_string(),
                content_id: None,
                inline: false,
                base64: Some("cmVwb3J0".to_string()),
                path: None,
            },
            Attachment {
                filename: "logo.png".to_string(),
                content_type: "image/png".to_string(),
                content_id: Some("logo".to_string()),
                inline: true,
                base64: Some("iVBORw==".to_string()),
                path: None,
            },
        ],
        crypto: None,
    };
    let message = build_message(&account_with_credential(password()), request).unwrap();
    let formatted = String::from_utf8(message.formatted()).unwrap();
    assert!(formatted.contains("Subject: Report"));
    assert!(formatted.contains("Message-ID: <report@example.com>"));
    assert!(formatted.contains("In-Reply-To: <previous@example.com>"));
    assert!(formatted.contains("References: <root@example.com> <previous@example.com>"));
    assert!(formatted.contains("X-Priority: 1"));
    assert!(formatted.contains("Importance: high"));
    assert!(formatted.contains("X-Campaign: quarterly"));
    assert!(formatted.contains("HTML report"));
    assert!(formatted.contains("multipart/mixed"));
    assert!(formatted.contains("multipart/related"));
    assert!(formatted.contains("multipart/alternative"));
    assert!(formatted.contains("Content-Disposition: inline"));
    assert!(formatted.contains("Content-ID: <logo>"));
    assert!(formatted.contains("report.txt"));
}

#[test]
fn build_message_supports_file_backed_attachment() {
    let path = std::env::temp_dir().join(format!(
        "mail-jni-attachment-{}-{}.txt",
        std::process::id(),
        "build-message"
    ));
    fs::write(&path, b"file backed report").unwrap();

    let request = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "File attachment".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "report.txt".to_string(),
            content_type: "text/plain".to_string(),
            content_id: None,
            inline: false,
            base64: None,
            path: Some(path.to_string_lossy().into_owned()),
        }],
        crypto: None,
    };

    let message = build_message(&account_with_credential(password()), request).unwrap();
    let formatted = String::from_utf8(message.formatted()).unwrap();
    assert!(formatted.contains("File attachment"));
    assert!(formatted.contains("report.txt"));

    let _ = fs::remove_file(path);
}

#[test]
fn reply_request_derives_threading_headers() {
    let request = ReplyRequest {
        original_message_id: "<original@example.com>".to_string(),
        original_references: vec!["<root@example.com>".to_string()],
        from: None,
        to: vec!["sender@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Status".to_string(),
        text: Some("Reply body".to_string()),
        html: None,
        message_id: Some("<reply@example.com>".to_string()),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: None,
    };
    let send = reply_to_send_request(request).unwrap();
    assert_eq!(send.subject, "Re: Status");
    assert_eq!(send.in_reply_to.as_deref(), Some("<original@example.com>"));
    assert_eq!(
        send.references,
        vec![
            "<root@example.com>".to_string(),
            "<original@example.com>".to_string()
        ]
    );

    let message = build_message(&account_with_credential(password()), send).unwrap();
    let formatted = String::from_utf8(message.formatted()).unwrap();
    assert!(formatted.contains("Subject: Re: Status"));
    assert!(formatted.contains("In-Reply-To: <original@example.com>"));
    assert!(formatted.contains("References: <root@example.com> <original@example.com>"));
}

#[test]
fn forward_request_derives_forward_subject_without_thread_headers() {
    let request = ForwardRequest {
        original_subject: "Status".to_string(),
        from: None,
        to: vec!["friend@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        text: Some("Forward body".to_string()),
        html: None,
        message_id: None,
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: None,
    };
    let send = forward_to_send_request(request);
    assert_eq!(send.subject, "Fwd: Status");
    assert_eq!(send.in_reply_to, None);
    assert!(send.references.is_empty());
}

#[test]
fn build_message_rejects_invalid_recipients_and_attachments() {
    let bad_recipient = SendRequest {
        from: None,
        to: vec!["not an email".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: None,
    };
    assert!(matches!(
        build_message(&account_with_credential(password()), bad_recipient),
        Err(MailJniError::InvalidRequest(_))
    ));

    let bad_attachment = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "bad.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            content_id: None,
            inline: false,
            base64: Some("not base64!!!".to_string()),
            path: None,
        }],
        crypto: None,
    };
    assert!(matches!(
        build_message(&account_with_credential(password()), bad_attachment),
        Err(MailJniError::InvalidRequest(_))
    ));

    let inline_without_content_id = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Bad inline".to_string(),
        text: Some("body".to_string()),
        html: Some("<img src=\"cid:logo\">".to_string()),
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "logo.png".to_string(),
            content_type: "image/png".to_string(),
            content_id: None,
            inline: true,
            base64: Some("iVBORw==".to_string()),
            path: None,
        }],
        crypto: None,
    };
    let error = build_message(
        &account_with_credential(password()),
        inline_without_content_id,
    )
    .unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("contentId"));

    let managed_header = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: vec![crate::models::HeaderEntry {
            name: "Subject".to_string(),
            value: "Injected".to_string(),
        }],
        attachments: Vec::new(),
        crypto: None,
    };
    assert!(matches!(
        build_message(&account_with_credential(password()), managed_header),
        Err(MailJniError::InvalidRequest(_))
    ));

    let injected_header_value = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Hello".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: vec![crate::models::HeaderEntry {
            name: "X-Workflow".to_string(),
            value: "ok\r\nBcc: attacker@example.com".to_string(),
        }],
        attachments: Vec::new(),
        crypto: None,
    };
    let error =
        build_message(&account_with_credential(password()), injected_header_value).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("custom header value"));

    let missing_attachment_source = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Missing source".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "missing.txt".to_string(),
            content_type: "text/plain".to_string(),
            content_id: None,
            inline: false,
            base64: None,
            path: None,
        }],
        crypto: None,
    };
    let error = build_message(
        &account_with_credential(password()),
        missing_attachment_source,
    )
    .unwrap_err();
    assert!(error.to_string().contains("exactly one"));

    let directory_attachment = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Directory source".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "dir.txt".to_string(),
            content_type: "text/plain".to_string(),
            content_id: None,
            inline: false,
            base64: None,
            path: Some(std::env::temp_dir().to_string_lossy().into_owned()),
        }],
        crypto: None,
    };
    let error =
        build_message(&account_with_credential(password()), directory_attachment).unwrap_err();
    assert!(error.to_string().contains("regular file"));
}

#[test]
fn attachment_debug_redacts_content_sources() {
    let attachment = Attachment {
        filename: "secret.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_id: None,
        inline: false,
        base64: Some("base64-payload".to_string()),
        path: Some("/tmp/private-report.pdf".to_string()),
    };

    let debug = format!("{attachment:?}");
    assert!(debug.contains("secret.pdf"));
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("base64-payload"));
    assert!(!debug.contains("/tmp/private-report.pdf"));
}

#[test]
fn mailbox_list_parser_extracts_names() {
    let raw = br#"* LIST (\HasNoChildren \Sent) "/" "Sent Mail"
* LIST (\HasNoChildren \Archive) "/" "Archive"
* LSUB (\HasNoChildren) "/" "Subscribed"
"#;
    let mailboxes = parse_mailbox_list(raw);
    assert_eq!(mailboxes[0].name, "Sent Mail");
    assert_eq!(mailboxes[0].delimiter.as_deref(), Some("/"));
    assert!(mailboxes[0].attributes.contains(&"\\Sent".to_string()));
    assert!(matches!(
        mailboxes[0].special_use,
        Some(crate::models::SpecialUse::Sent)
    ));
    assert_eq!(mailboxes[1].name, "Archive");
    assert_eq!(mailboxes[2].name, "Subscribed");
}

#[test]
fn mailbox_list_parser_ignores_tagged_completion_lines() {
    let raw = br#"* LIST (\Inbox) "/" "Inbox"
A0004 OK LIST completed
"#;
    let mailboxes = parse_mailbox_list(raw);
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, "Inbox");
}

#[test]
fn special_folder_discovery_maps_advertised_mailboxes() {
    let raw = br#"* LIST (\HasNoChildren) "/" "INBOX"
* LIST (\HasNoChildren \Sent) "/" "Sent Mail"
* LIST (\HasNoChildren \Drafts) "/" "Drafts"
* LIST (\HasNoChildren \Trash) "/" "Trash"
* LIST (\HasNoChildren \Junk) "/" "Spam"
"#;
    let folders = special_folders(&parse_mailbox_list(raw));
    assert_eq!(folders.inbox.as_deref(), Some("INBOX"));
    assert_eq!(folders.sent.as_deref(), Some("Sent Mail"));
    assert_eq!(folders.drafts.as_deref(), Some("Drafts"));
    assert_eq!(folders.trash.as_deref(), Some("Trash"));
    assert_eq!(folders.junk.as_deref(), Some("Spam"));
    assert_eq!(folders.archive, None);
}

#[test]
fn special_folder_discovery_falls_back_to_provider_names() {
    let raw = br#"* LIST (\HasNoChildren) "/" "INBOX"
* LIST (\HasNoChildren) "/" "Sent Mail"
* LIST (\HasNoChildren) "/" "Drafts"
* LIST (\HasNoChildren) "/" "Deleted Items"
* LIST (\HasNoChildren) "/" "[Gmail]/All Mail"
* LIST (\HasNoChildren) "/" "Junk Email"
"#;
    let folders = special_folders(&parse_mailbox_list(raw));
    assert_eq!(folders.inbox.as_deref(), Some("INBOX"));
    assert_eq!(folders.sent.as_deref(), Some("Sent Mail"));
    assert_eq!(folders.drafts.as_deref(), Some("Drafts"));
    assert_eq!(folders.trash.as_deref(), Some("Deleted Items"));
    assert_eq!(folders.archive.as_deref(), Some("[Gmail]/All Mail"));
    assert_eq!(folders.junk.as_deref(), Some("Junk Email"));
}

#[test]
fn special_folder_targets_map_provider_actions() {
    let raw = br#"* LIST (\HasNoChildren) "/" "INBOX"
* LIST (\HasNoChildren) "/" "[Gmail]/All Mail"
* LIST (\HasNoChildren) "/" "Sent Mail"
* LIST (\HasNoChildren) "/" "Drafts"
* LIST (\HasNoChildren) "/" "Deleted Items"
* LIST (\HasNoChildren) "/" "Junk Email"
"#;
    let folders = special_folders(&parse_mailbox_list(raw));
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Archive),
        Some("[Gmail]/All Mail")
    );
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Drafts),
        Some("Drafts")
    );
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Sent),
        Some("Sent Mail")
    );
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Spam),
        Some("Junk Email")
    );
    assert_eq!(
        special_folder_target(&folders, SpecialFolderAction::Trash),
        Some("Deleted Items")
    );
}

