// parsing tests.

#[test]
fn message_summary_parses_common_headers_and_preview() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>, Team: Carol <carol@example.com>;\r\nCc: Dan <dan@example.com>\r\nReply-To: Support <support@example.com>\r\nMessage-ID: <m1@example.com>\r\nList-Unsubscribe: <mailto:unsubscribe@example.com>, <https://example.com/unsubscribe/123>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nSubject: Hi\r\nDate: Tue, 30 Jun 2026 10:00:00 +0000\r\n\r\nHello from the body.";
    let summary = summary_from_fetch(
        7,
        Some(99),
        vec!["\\Seen".to_string(), "\\Flagged".to_string()],
        Some("30-Jun-2026 10:00:00 +0000".to_string()),
        Some(128),
        Some(raw),
    );
    assert_eq!(summary.seq, 7);
    assert_eq!(summary.uid, Some(99));
    assert_eq!(summary.flags, vec!["\\Seen", "\\Flagged"]);
    assert!(summary.seen);
    assert!(summary.flagged);
    assert!(!summary.answered);
    assert_eq!(
        summary.internal_date.as_deref(),
        Some("30-Jun-2026 10:00:00 +0000")
    );
    assert_eq!(summary.size, Some(128));
    assert_eq!(summary.subject.as_deref(), Some("Hi"));
    assert_eq!(summary.from.as_deref(), Some("Alice <alice@example.com>"));
    assert_eq!(
        summary.to,
        vec![
            "Bob <bob@example.com>".to_string(),
            "Carol <carol@example.com>".to_string()
        ]
    );
    assert_eq!(summary.cc, vec!["Dan <dan@example.com>"]);
    assert_eq!(summary.reply_to, vec!["Support <support@example.com>"]);
    assert_eq!(summary.message_id.as_deref(), Some("m1@example.com"));
    assert!(summary.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("Message-ID") && header.value == "<m1@example.com>"
    }));
    assert!(summary.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("Reply-To")
            && header.value == "Support <support@example.com>"
    }));
    assert_eq!(
        summary.list_unsubscribe,
        vec![
            "mailto:unsubscribe@example.com".to_string(),
            "https://example.com/unsubscribe/123".to_string()
        ]
    );
    assert_eq!(
        summary.list_unsubscribe_post.as_deref(),
        Some("List-Unsubscribe=One-Click")
    );
    assert_eq!(summary.preview.as_deref(), Some("Hello from the body."));
    assert_eq!(summary.attachment_count, 0);
    assert!(summary.date.unwrap().starts_with("2026-06-30"));
}

#[test]
fn message_summary_handles_missing_body() {
    let summary = summary_from_fetch(1, None, Vec::new(), None, None, None);
    assert_eq!(summary.seq, 1);
    assert_eq!(summary.uid, None);
    assert!(summary.flags.is_empty());
    assert!(!summary.seen);
    assert_eq!(summary.subject, None);
    assert_eq!(summary.preview, None);
}

#[test]
fn message_summary_header_only_fetch_skips_preview() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Header Only\r\nDate: Tue, 30 Jun 2026 10:00:00 +0000\r\n\r\n";
    let summary = summary_from_fetch(
        2,
        Some(44),
        Vec::new(),
        Some("30-Jun-2026 10:00:00 +0000".to_string()),
        Some(256),
        Some(raw),
    );
    assert_eq!(summary.subject.as_deref(), Some("Header Only"));
    assert_eq!(summary.from.as_deref(), Some("Alice <alice@example.com>"));
    assert_eq!(summary.to, vec!["Bob <bob@example.com>"]);
    assert_eq!(summary.preview, None);
    assert_eq!(summary.size, Some(256));
}

#[test]
fn message_summary_reports_crypto_for_protected_mime_headers() {
    let openpgp_signed = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Signed\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n--sig\r\nContent-Type: text/plain\r\n\r\nSigned text\r\n--sig\r\nContent-Type: application/pgp-signature\r\n\r\nfake\r\n--sig--\r\n";
    let summary = summary_from_fetch(3, Some(45), Vec::new(), None, None, Some(openpgp_signed));
    assert_eq!(summary.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(summary.crypto.signed);
    assert!(!summary.crypto.encrypted);
    assert_eq!(
        summary.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );

    let openpgp_attached_encrypted = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Attached encrypted\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n--outer\r\nContent-Type: text/plain\r\n\r\nEncrypted message attached.\r\n--outer\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\"\r\n\r\n--enc\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--enc\r\nContent-Type: application/octet-stream\r\n\r\nfake\r\n--enc--\r\n--outer--\r\n";
    let summary = summary_from_fetch(
        4,
        Some(46),
        Vec::new(),
        None,
        None,
        Some(openpgp_attached_encrypted),
    );
    assert_eq!(summary.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(!summary.crypto.signed);
    assert!(summary.crypto.encrypted);

    let smime_attached_signed = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Attached signed\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n--outer\r\nContent-Type: text/plain\r\n\r\nSigned message attached.\r\n--outer\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n--outer--\r\n";
    let summary = summary_from_fetch(
        5,
        Some(47),
        Vec::new(),
        None,
        None,
        Some(smime_attached_signed),
    );
    assert_eq!(summary.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(summary.crypto.signed);
    assert!(!summary.crypto.encrypted);
    assert_eq!(
        summary.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );

    let smime_encrypted = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Encrypted\r\nContent-Type: application/pkcs7-mime; smime-type=authEnveloped-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n";
    let summary = summary_from_fetch(6, Some(48), Vec::new(), None, None, Some(smime_encrypted));
    assert_eq!(summary.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(!summary.crypto.signed);
    assert!(summary.crypto.encrypted);
}

#[test]
fn message_body_parses_text_and_recipients() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>, carol@example.com\r\nCc: Dan <dan@example.com>\r\nReply-To: Support <support@example.com>\r\nMessage-ID: <body@example.com>\r\nIn-Reply-To: <parent@example.com>\r\nReferences: <root@example.com> <parent@example.com>\r\nList-Unsubscribe: mailto:unsubscribe@example.com, https://example.com/unsubscribe/123\r\nSubject: Body\r\n\r\nBody text";
    let body = body_from_raw(12, raw, true);
    assert_eq!(body.uid, 12);
    assert_eq!(body.subject.as_deref(), Some("Body"));
    assert_eq!(body.from.as_deref(), Some("Alice <alice@example.com>"));
    assert_eq!(body.to.len(), 2);
    assert_eq!(body.cc, vec!["Dan <dan@example.com>"]);
    assert_eq!(body.reply_to, vec!["Support <support@example.com>"]);
    assert_eq!(body.message_id.as_deref(), Some("body@example.com"));
    assert_eq!(body.in_reply_to, vec!["parent@example.com"]);
    assert_eq!(
        body.references,
        vec!["root@example.com", "parent@example.com"]
    );
    assert!(body.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("References")
            && header.value == "<root@example.com> <parent@example.com>"
    }));
    assert!(body.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("In-Reply-To") && header.value == "<parent@example.com>"
    }));
    assert_eq!(
        body.list_unsubscribe,
        vec![
            "mailto:unsubscribe@example.com".to_string(),
            "https://example.com/unsubscribe/123".to_string()
        ]
    );
    assert_eq!(body.list_unsubscribe_post, None);
    assert_eq!(body.text.as_deref(), Some("Body text"));
    assert_eq!(body.text_parts, vec!["Body text"]);
    assert!(body.html_parts.is_empty());
    assert!(body.attachments.is_empty());
    assert!(body.raw.contains("Subject: Body"));
}

#[test]
fn message_body_lists_all_text_and_html_parts() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Alternatives\r\nContent-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n--alt\r\nContent-Type: text/plain\r\n\r\nPlain one\r\n--alt\r\nContent-Type: text/html\r\n\r\n<p>HTML one</p>\r\n--alt\r\nContent-Type: text/plain\r\n\r\nPlain two\r\n--alt--\r\n";
    let body = body_from_raw(13, raw, false);
    assert_eq!(body.text.as_deref(), Some("Plain one"));
    assert_eq!(body.html.as_deref(), Some("<p>HTML one</p>"));
    assert_eq!(
        body.text_parts,
        vec!["Plain one".to_string(), "Plain two".to_string()]
    );
    assert_eq!(body.html_parts, vec!["<p>HTML one</p>".to_string()]);
}

#[test]
fn message_body_can_omit_raw_payload() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Body\r\n\r\nBody text";
    let body = body_from_raw(12, raw, false);
    assert_eq!(body.subject.as_deref(), Some("Body"));
    assert_eq!(body.text.as_deref(), Some("Body text"));
    assert!(body.raw.is_empty());
}

#[test]
fn message_body_detects_openpgp_signed_mime() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Signed\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n--sig\r\nContent-Type: text/plain\r\n\r\nSigned text\r\n--sig\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nfake\r\n-----END PGP SIGNATURE-----\r\n--sig--\r\n";
    let body = body_from_raw(30, raw, false);
    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(body.crypto.signed);
    assert!(!body.crypto.encrypted);
    assert_eq!(
        body.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn message_body_verifies_openpgp_signed_attached_mime() {
    use sequoia_openpgp::cert::prelude::CertBuilder;
    use sequoia_openpgp::serialize::SerializeInto;

    let (cert, _) = CertBuilder::general_purpose(Some("attached-signer@example.com"))
        .generate()
        .expect("generate OpenPGP cert");
    let public = String::from_utf8(cert.armored().to_vec().expect("armor public cert")).unwrap();
    let private = String::from_utf8(
        cert.as_tsk()
            .armored()
            .to_vec()
            .expect("armor private cert"),
    )
    .unwrap();
    let request = SendRequest {
        from: None,
        to: vec!["recipient@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attached signed OpenPGP".to_string(),
        text: Some("Verified attached OpenPGP body".to_string()),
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
                public_material: Some(CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public.clone(),
                    passphrase: None,
                }),
                private_material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: private,
                    passphrase: None,
                },
            }),
            recipients: Vec::new(),
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose signed OpenPGP message");
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(
        b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Attached signed OpenPGP\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
    );
    wrapped.extend_from_slice(
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSigned message attached.\r\n",
    );
    wrapped.extend_from_slice(b"--outer\r\n");
    wrapped.extend_from_slice(&protected.raw);
    if !wrapped.ends_with(b"\r\n") {
        wrapped.extend_from_slice(b"\r\n");
    }
    wrapped.extend_from_slice(b"--outer--\r\n");

    let body = body_from_raw_with_options(
        83,
        &wrapped,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: Some(CryptoVerificationOptions {
                materials: vec![CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public,
                    passphrase: None,
                }],
                trusted_signer_ids: Vec::new(),
                rejected_signer_ids: Vec::new(),
                require_signed: true,
                require_valid_signature: true,
                require_trusted_signer: false,
            }),
            crypto_decryption: None,
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(body.crypto.signed);
    assert_eq!(body.crypto.signature_status, CryptoSignatureStatus::Valid);
    // The text next to the signed part is not protected by its signature.
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Failed);
    assert!(
        body.crypto
            .errors
            .iter()
            .any(|error| error == crate::crypto::PARTIAL_SIGNATURE_ERROR)
    );
}

#[test]
fn message_body_detects_smime_enveloped_mime() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Encrypted\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n";
    let body = body_from_raw(31, raw, false);
    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(!body.crypto.signed);
    assert!(body.crypto.encrypted);
}

#[test]
fn message_body_detects_smime_auth_enveloped_mime() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Encrypted\r\nContent-Type: application/pkcs7-mime; smime-type=authEnveloped-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n";
    let body = body_from_raw(31, raw, false);
    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(!body.crypto.signed);
    assert!(body.crypto.encrypted);
}

#[test]
fn message_body_detects_smime_opaque_signed_mime() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Signed\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n";
    let body = body_from_raw(32, raw, false);
    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.signed);
    assert!(!body.crypto.encrypted);
    assert_eq!(
        body.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn message_body_verifies_smime_signed_attached_mime() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        CertificateParams::new(vec!["attached-smime@example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "attached-smime@example.com");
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
        to: vec!["recipient@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attached signed S/MIME".to_string(),
        text: Some("Verified attached S/MIME body".to_string()),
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
            recipients: Vec::new(),
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose signed S/MIME message");
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(
        b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Attached signed S/MIME\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
    );
    wrapped.extend_from_slice(
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSigned message attached.\r\n",
    );
    wrapped.extend_from_slice(b"--outer\r\n");
    wrapped.extend_from_slice(&protected.raw);
    if !wrapped.ends_with(b"\r\n") {
        wrapped.extend_from_slice(b"\r\n");
    }
    wrapped.extend_from_slice(b"--outer--\r\n");

    let body = body_from_raw_with_options(
        84,
        &wrapped,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: Some(CryptoVerificationOptions {
                materials: vec![cert_material],
                trusted_signer_ids: Vec::new(),
                rejected_signer_ids: Vec::new(),
                require_signed: true,
                require_valid_signature: true,
                require_trusted_signer: false,
            }),
            crypto_decryption: None,
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.signed);
    assert_eq!(body.crypto.signature_status, CryptoSignatureStatus::Valid);
    // The text next to the signed part is not protected by its signature.
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Failed);
    assert!(
        body.crypto
            .errors
            .iter()
            .any(|error| error == crate::crypto::PARTIAL_SIGNATURE_ERROR)
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn message_body_verifies_smime_opaque_signed_attached_mime() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        CertificateParams::new(vec!["attached-opaque-smime@example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "attached-opaque-smime@example.com");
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
        to: vec!["recipient@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attached opaque signed S/MIME".to_string(),
        text: Some("Verified attached opaque S/MIME body".to_string()),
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
            recipients: Vec::new(),
            detached_signature: false,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose opaque signed S/MIME message");
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(
        b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Attached opaque signed S/MIME\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
    );
    wrapped.extend_from_slice(
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOpaque signed message attached.\r\n",
    );
    wrapped.extend_from_slice(b"--outer\r\n");
    wrapped.extend_from_slice(&protected.raw);
    if !wrapped.ends_with(b"\r\n") {
        wrapped.extend_from_slice(b"\r\n");
    }
    wrapped.extend_from_slice(b"--outer--\r\n");

    let body = body_from_raw_with_options(
        85,
        &wrapped,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: Some(CryptoVerificationOptions {
                materials: vec![cert_material],
                trusted_signer_ids: Vec::new(),
                rejected_signer_ids: Vec::new(),
                require_signed: true,
                require_valid_signature: true,
                require_trusted_signer: false,
            }),
            crypto_decryption: None,
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.signed);
    assert_eq!(body.crypto.signature_status, CryptoSignatureStatus::Valid);
    // The text next to the signed part is not protected by its signature.
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Failed);
    assert!(
        body.crypto
            .errors
            .iter()
            .any(|error| error == crate::crypto::PARTIAL_SIGNATURE_ERROR)
    );
}
