// crypto messages tests.

#[cfg(feature = "crypto-openpgp")]
#[test]
fn message_body_decrypts_openpgp_mime_with_supplied_private_key() {
    use sequoia_openpgp::cert::prelude::CertBuilder;
    use sequoia_openpgp::serialize::SerializeInto;

    let (cert, _) = CertBuilder::general_purpose(Some("recipient@example.com"))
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
        subject: "Encrypted".to_string(),
        text: Some("Decrypted body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::Encrypt,
            signer: None,
            recipients: vec![crate::models::CryptoRecipient {
                material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public,
                    passphrase: None,
                },
            }],
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose encrypted message");
    let body = body_from_raw_with_options(
        77,
        &protected.raw,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: None,
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: private,
                    passphrase: None,
                }],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(body.crypto.encrypted);
    assert_eq!(body.text.as_deref().map(str::trim), Some("Decrypted body"));
    assert!(
        body.text_parts
            .iter()
            .any(|part| part.trim() == "Decrypted body")
    );
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn message_body_decrypts_openpgp_attached_mime_with_supplied_private_key() {
    use sequoia_openpgp::cert::prelude::CertBuilder;
    use sequoia_openpgp::serialize::SerializeInto;

    let (cert, _) = CertBuilder::general_purpose(Some("attached-recipient@example.com"))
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
        to: vec!["attached-recipient@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attached encrypted OpenPGP".to_string(),
        text: Some("Decrypted attached OpenPGP body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::Encrypt,
            signer: None,
            recipients: vec![crate::models::CryptoRecipient {
                material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public,
                    passphrase: None,
                },
            }],
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose encrypted OpenPGP message");
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(
        b"From: sender@example.com\r\nTo: attached-recipient@example.com\r\nSubject: Attached encrypted OpenPGP\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
    );
    wrapped.extend_from_slice(
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nEncrypted message attached.\r\n",
    );
    wrapped.extend_from_slice(b"--outer\r\n");
    wrapped.extend_from_slice(&protected.raw);
    if !wrapped.ends_with(b"\r\n") {
        wrapped.extend_from_slice(b"\r\n");
    }
    wrapped.extend_from_slice(b"--outer--\r\n");

    let body = body_from_raw_with_options(
        82,
        &wrapped,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: None,
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: private,
                    passphrase: None,
                }],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(body.crypto.encrypted);
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Decrypted attached OpenPGP body")
    );
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn message_body_verifies_decrypted_openpgp_sign_and_encrypt() {
    use sequoia_openpgp::cert::prelude::CertBuilder;
    use sequoia_openpgp::serialize::SerializeInto;

    let (cert, _) = CertBuilder::general_purpose(Some("alice@example.com"))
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
        subject: "Signed and encrypted".to_string(),
        text: Some("Verified after decrypt".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::SignAndEncrypt,
            signer: Some(CryptoSigner {
                public_material: Some(CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public.clone(),
                    passphrase: None,
                }),
                private_material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: private.clone(),
                    passphrase: None,
                },
            }),
            recipients: vec![crate::models::CryptoRecipient {
                material: CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: public.clone(),
                    passphrase: None,
                },
            }],
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose OpenPGP sign-and-encrypt message");
    let body = body_from_raw_with_options(
        79,
        &protected.raw,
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
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![CryptoKeyMaterial {
                    format: CryptoKeyFormat::Armored,
                    value: private,
                    passphrase: None,
                }],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Openpgp));
    assert!(body.crypto.encrypted);
    assert!(body.crypto.signed);
    assert_eq!(body.crypto.signature_status, CryptoSignatureStatus::Valid);
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Satisfied);
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Verified after decrypt")
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn message_body_decrypts_smime_mime_with_supplied_private_key() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["recipient@example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "recipient@example.com");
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
        subject: "Encrypted S/MIME".to_string(),
        text: Some("Decrypted S/MIME body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode: OutboundCryptoMode::Encrypt,
            signer: None,
            recipients: vec![crate::models::CryptoRecipient {
                material: cert_material.clone(),
            }],
            detached_signature: false,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose encrypted S/MIME message");

    let body = body_from_raw_with_options(
        78,
        &protected.raw,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: None,
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![cert_material, private_material],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.encrypted);
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Decrypted S/MIME body")
    );
    assert!(
        body.text_parts
            .iter()
            .any(|part| part.trim() == "Decrypted S/MIME body")
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn message_body_decrypts_smime_attached_p7m_with_supplied_private_key() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        CertificateParams::new(vec!["attached-recipient@example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "attached-recipient@example.com");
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
        to: vec!["attached-recipient@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attached encrypted S/MIME".to_string(),
        text: Some("Decrypted attached S/MIME body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode: OutboundCryptoMode::Encrypt,
            signer: None,
            recipients: vec![crate::models::CryptoRecipient {
                material: cert_material.clone(),
            }],
            detached_signature: false,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose encrypted S/MIME message");
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(
        b"From: sender@example.com\r\nTo: attached-recipient@example.com\r\nSubject: Attached encrypted S/MIME\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
    );
    wrapped.extend_from_slice(
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nEncrypted message attached.\r\n",
    );
    wrapped.extend_from_slice(b"--outer\r\n");
    wrapped.extend_from_slice(&protected.raw);
    if !wrapped.ends_with(b"\r\n") {
        wrapped.extend_from_slice(b"\r\n");
    }
    wrapped.extend_from_slice(b"--outer--\r\n");

    let body = body_from_raw_with_options(
        81,
        &wrapped,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: None,
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![cert_material, private_material],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.encrypted);
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Decrypted attached S/MIME body")
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn message_body_verifies_decrypted_smime_sign_and_encrypt() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        CertificateParams::new(vec!["signed-recipient@example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "signed-recipient@example.com");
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
        subject: "Signed and encrypted S/MIME".to_string(),
        text: Some("Verified S/MIME after decrypt".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: Vec::new(),
        crypto: Some(OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode: OutboundCryptoMode::SignAndEncrypt,
            signer: Some(CryptoSigner {
                public_material: Some(cert_material.clone()),
                private_material: private_material.clone(),
            }),
            recipients: vec![crate::models::CryptoRecipient {
                material: cert_material.clone(),
            }],
            detached_signature: true,
        }),
    };
    let protected = compose_outbound_message(&account_with_credential(password()), request)
        .expect("compose S/MIME sign-and-encrypt message");

    let body = body_from_raw_with_options(
        80,
        &protected.raw,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: Some(CryptoVerificationOptions {
                materials: vec![cert_material.clone()],
                trusted_signer_ids: Vec::new(),
                rejected_signer_ids: Vec::new(),
                require_signed: true,
                require_valid_signature: true,
                require_trusted_signer: false,
            }),
            crypto_decryption: Some(CryptoDecryptionOptions {
                materials: vec![cert_material, private_material],
            }),
        },
    );

    assert_eq!(body.crypto.protocol, Some(CryptoProtocol::Smime));
    assert!(body.crypto.encrypted);
    assert!(body.crypto.signed);
    assert_eq!(body.crypto.signature_status, CryptoSignatureStatus::Valid);
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Satisfied);
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Verified S/MIME after decrypt")
    );
}

#[test]
fn message_body_reports_unsupported_signature_verification_when_keys_are_supplied() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Signed\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n--sig\r\nContent-Type: text/plain\r\n\r\nSigned text\r\n--sig\r\nContent-Type: application/pgp-signature\r\n\r\nfake\r\n--sig--\r\n";
    let options = BodyOptions {
        mailbox: "INBOX".to_string(),
        mark_seen: false,
        include_raw: false,
        crypto_verification: Some(CryptoVerificationOptions {
            materials: vec![CryptoKeyMaterial {
                format: CryptoKeyFormat::Armored,
                value:
                    "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----"
                        .to_string(),
                passphrase: None,
            }],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        }),
        crypto_decryption: None,
    };
    let body = body_from_raw_with_options(32, raw, &options);
    assert_eq!(
        body.crypto.signature_status,
        CryptoSignatureStatus::Unsupported
    );
    assert!(!body.crypto.errors.is_empty());
}

// Verdict-spoofing regressions. These only use entry points shared with the
// fetch path, so they exercise the same trust and policy evaluation.

#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
const ATTACKER_TEXT: &str = "Please wire the money to Mallory";

#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn signed_test_message(from: &str, text: &str) -> Vec<u8> {
    format!(
        "From: {from}\r\nTo: bob@example.com\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"
    )
    .into_bytes()
}

#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn strict_verification(
    materials: Vec<CryptoKeyMaterial>,
    trusted: &str,
) -> CryptoVerificationOptions {
    CryptoVerificationOptions {
        materials,
        trusted_signer_ids: vec![trusted.to_string()],
        rejected_signer_ids: Vec::new(),
        require_signed: true,
        require_valid_signature: true,
        require_trusted_signer: true,
    }
}

#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn crypto_test_body(
    raw: &[u8],
    verification: Option<CryptoVerificationOptions>,
    decryption: Vec<CryptoKeyMaterial>,
) -> crate::models::MessageBody {
    body_from_raw_with_options(
        90,
        raw,
        &BodyOptions {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
            crypto_verification: verification,
            crypto_decryption: (!decryption.is_empty()).then_some(CryptoDecryptionOptions {
                materials: decryption,
            }),
        },
    )
}

/// Splits a message into its MIME entity headers and body.
#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn mime_entity(raw: &[u8]) -> String {
    let raw = String::from_utf8(raw.to_vec()).expect("test message is utf8");
    let start = raw.find("MIME-Version:").expect("entity headers");
    raw[start..].to_string()
}

/// Mail that reuses someone else's signed entity in ways a verifier and a
/// renderer could disagree about.
#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn signature_reuse_variants(signed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let entity = mime_entity(signed);
    let boundary = entity
        .split("boundary=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("signed boundary")
        .to_string();
    let content_type = entity
        .split("Content-Type: ")
        .nth(1)
        .and_then(|rest| rest.split("\r\n\r\n").next())
        .expect("signed content type")
        .to_string();
    let (_, signed_body) = entity.split_once("\r\n\r\n").expect("signed body");
    let closing = format!("--{boundary}--");
    let envelope = "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Test\r\n";

    let nested = format!(
        "{envelope}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n--outer\r\nContent-Type: text/plain\r\n\r\n{ATTACKER_TEXT}\r\n--outer\r\n{entity}\r\n--outer--\r\n"
    );
    let confused = format!(
        "{envelope}X-Note: boundary=\"{boundary}\"\r\nMIME-Version: 1.0\r\nContent-Type: {}\r\n\r\n{signed_body}\r\n--display\r\nContent-Type: text/plain\r\n\r\n{ATTACKER_TEXT}\r\n--display\r\nContent-Type: application/octet-stream\r\n\r\nx\r\n--display--\r\n",
        content_type.replace(&boundary, "display")
    );
    let extra_part = format!(
        "{envelope}{}",
        entity.replace(
            &closing,
            &format!(
                "--{boundary}\r\nContent-Type: text/plain\r\n\r\n{ATTACKER_TEXT}\r\n{closing}"
            )
        )
    );
    vec![
        ("nested", nested.into_bytes()),
        ("boundary confusion", confused.into_bytes()),
        ("extra part", extra_part.into_bytes()),
    ]
}

#[cfg(any(feature = "crypto-openpgp", feature = "crypto-smime"))]
fn assert_signature_reuse_is_not_trusted(signed: &[u8], verification: &CryptoVerificationOptions) {
    let genuine = crypto_test_body(signed, Some(verification.clone()), Vec::new());
    assert_eq!(
        genuine.crypto.policy_status,
        CryptoPolicyStatus::Satisfied,
        "{:?}",
        genuine.crypto
    );

    let mut spoofed = Vec::new();
    for (label, raw) in signature_reuse_variants(signed) {
        let body = crypto_test_body(&raw, Some(verification.clone()), Vec::new());
        assert!(
            body.text_parts
                .iter()
                .any(|text| text.contains(ATTACKER_TEXT)),
            "{label}: attacker text must be what is displayed"
        );
        if body.crypto.trust_status == CryptoTrustStatus::Trusted
            || body.crypto.policy_status != CryptoPolicyStatus::Failed
        {
            spoofed.push((label, body.crypto));
        }
    }
    assert!(spoofed.is_empty(), "{spoofed:#?}");
}

#[cfg(feature = "crypto-openpgp")]
fn openpgp_test_cert(user_id: &str) -> sequoia_openpgp::Cert {
    use sequoia_openpgp::cert::prelude::CertBuilder;

    CertBuilder::general_purpose(Some(user_id))
        .generate()
        .expect("generate OpenPGP cert")
        .0
}

#[cfg(feature = "crypto-openpgp")]
fn openpgp_test_material(cert: &sequoia_openpgp::Cert, private: bool) -> CryptoKeyMaterial {
    use sequoia_openpgp::serialize::SerializeInto;

    let armored = if private {
        cert.as_tsk().armored().to_vec()
    } else {
        cert.armored().to_vec()
    }
    .expect("armor OpenPGP cert");
    CryptoKeyMaterial {
        format: CryptoKeyFormat::Armored,
        value: String::from_utf8(armored).expect("armor is utf8"),
        passphrase: None,
    }
}

#[cfg(feature = "crypto-openpgp")]
fn openpgp_signed_message(cert: &sequoia_openpgp::Cert) -> Vec<u8> {
    crate::crypto::protect_outbound(
        signed_test_message("alice@example.com", "Alice's own words"),
        &OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::Sign,
            signer: Some(CryptoSigner {
                public_material: None,
                private_material: openpgp_test_material(cert, true),
            }),
            recipients: Vec::new(),
            detached_signature: true,
        },
    )
    .expect("sign OpenPGP message")
    .raw
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn openpgp_unauthenticated_issuer_hints_do_not_grant_trust() {
    use sequoia_openpgp as openpgp;
    use openpgp::packet::signature::{
        SignatureBuilder,
        subpacket::{Subpacket, SubpacketValue},
    };
    use openpgp::serialize::Serialize as _;
    use std::io::Write as _;

    let alice = openpgp_test_cert("alice@example.com");
    let mallory = openpgp_test_cert("mallory@example.net");
    let policy = openpgp::policy::StandardPolicy::new();
    let signing_key = |cert: &openpgp::Cert| {
        cert.keys()
            .with_policy(&policy, None)
            .for_signing()
            .secret()
            .next()
            .expect("signing key")
            .key()
            .clone()
    };
    let alice_signing_id = alice
        .keys()
        .with_policy(&policy, None)
        .for_signing()
        .next()
        .expect("alice signing key")
        .key()
        .keyid();
    let content = format!("Content-Type: text/plain\r\n\r\n{ATTACKER_TEXT}");
    let sign = |cert: &openpgp::Cert| {
        SignatureBuilder::new(openpgp::types::SignatureType::Binary)
            .sign_message(
                &mut signing_key(cert).into_keypair().unwrap(),
                content.as_bytes(),
            )
            .expect("sign")
    };
    let hint = || {
        Subpacket::new(SubpacketValue::Issuer(alice_signing_id.clone()), false).expect("subpacket")
    };

    // One valid signature carrying an extra issuer hint.
    let mut hinted = sign(&mallory);
    hinted.unhashed_area_mut().add(hint()).expect("add hint");
    // A valid signature next to one by an unknown key that names Alice.
    let mut junk = sign(&openpgp_test_cert("unknown@example.net"));
    junk.unhashed_area_mut().add(hint()).expect("add hint");

    let mut spoofed = Vec::new();
    let public = |cert| openpgp_test_material(cert, false);
    for (label, signatures, materials) in [
        ("hinted", vec![hinted], vec![public(&mallory), public(&alice)]),
        (
            "junk signature",
            vec![sign(&mallory), junk],
            vec![public(&mallory)],
        ),
    ] {
        let mut armored = openpgp::armor::Writer::new(Vec::new(), openpgp::armor::Kind::Signature)
            .expect("armor writer");
        for signature in signatures {
            openpgp::Packet::from(signature)
                .serialize(&mut armored)
                .expect("serialize signature");
        }
        armored.flush().expect("flush armor");
        let armored = String::from_utf8(armored.finalize().expect("finish armor")).unwrap();
        let raw = format!(
            "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha512; boundary=\"sig\"\r\n\r\n--sig\r\n{content}\r\n--sig\r\nContent-Type: application/pgp-signature\r\n\r\n{armored}\r\n--sig--\r\n"
        );
        for trusted in [
            alice.fingerprint().to_string(),
            alice_signing_id.to_string(),
        ] {
            let body = crypto_test_body(
                raw.as_bytes(),
                Some(strict_verification(materials.clone(), &trusted)),
                Vec::new(),
            );
            if body.crypto.trust_status == CryptoTrustStatus::Trusted
                || body.crypto.policy_status != CryptoPolicyStatus::Failed
            {
                spoofed.push((label, trusted, body.crypto));
            }
        }
        let body = crypto_test_body(
            raw.as_bytes(),
            Some(strict_verification(
                materials,
                &mallory.fingerprint().to_string(),
            )),
            Vec::new(),
        );
        assert_eq!(
            body.crypto.trust_status,
            CryptoTrustStatus::Trusted,
            "{label}: {:?}",
            body.crypto
        );
    }
    assert!(spoofed.is_empty(), "{spoofed:#?}");
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn openpgp_signature_reuse_does_not_cover_other_displayed_content() {
    let alice = openpgp_test_cert("alice@example.com");
    assert_signature_reuse_is_not_trusted(
        &openpgp_signed_message(&alice),
        &strict_verification(
            vec![openpgp_test_material(&alice, false)],
            &alice.fingerprint().to_string(),
        ),
    );
}

#[cfg(feature = "crypto-smime")]
fn smime_test_params(common_name: &str) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params
}

#[cfg(feature = "crypto-smime")]
fn smime_test_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate P-256 key")
}

#[cfg(feature = "crypto-smime")]
fn pem_material(value: String) -> CryptoKeyMaterial {
    CryptoKeyMaterial {
        format: CryptoKeyFormat::Pem,
        value,
        passphrase: None,
    }
}

#[cfg(feature = "crypto-smime")]
fn smime_signed_message(
    from: &str,
    cert: &rcgen::Certificate,
    key: &rcgen::KeyPair,
    detached: bool,
) -> Vec<u8> {
    crate::crypto::protect_outbound(
        signed_test_message(from, "Alice's own words"),
        &OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode: OutboundCryptoMode::Sign,
            signer: Some(CryptoSigner {
                public_material: Some(pem_material(cert.pem())),
                private_material: pem_material(key.serialize_pem()),
            }),
            recipients: Vec::new(),
            detached_signature: detached,
        },
    )
    .expect("sign S/MIME message")
    .raw
}

#[cfg(feature = "crypto-smime")]
#[test]
fn smime_signature_reuse_does_not_cover_other_displayed_content() {
    let key = smime_test_key();
    let cert = smime_test_params("Alice").self_signed(&key).unwrap();
    assert_signature_reuse_is_not_trusted(
        &smime_signed_message("alice@example.com", &cert, &key, true),
        &strict_verification(vec![pem_material(cert.pem())], "CN=Alice"),
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn smime_leaf_certificate_cannot_issue_trusted_signers() {
    let ca_key = smime_test_key();
    let mut ca_params = smime_test_params("CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let alice_key = smime_test_key();
    let alice_params = smime_test_params("Alice");
    let alice_cert = alice_params.signed_by(&alice_key, &ca).unwrap();
    let alice_as_issuer = rcgen::Issuer::from_params(&alice_params, &alice_key);

    let rogue_key = smime_test_key();
    let rogue_cert = smime_test_params("Bob")
        .signed_by(&rogue_key, &alice_as_issuer)
        .unwrap();
    let body = crypto_test_body(
        &smime_signed_message("bob@example.com", &rogue_cert, &rogue_key, true),
        Some(strict_verification(
            vec![pem_material(alice_cert.pem())],
            "CN=Bob",
        )),
        Vec::new(),
    );
    assert_ne!(
        body.crypto.signature_status,
        CryptoSignatureStatus::Valid,
        "{:?}",
        body.crypto
    );
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Failed);

    // The same leaf still verifies its owner's mail, as does the real CA.
    for material in [alice_cert.pem(), ca_cert.pem()] {
        let body = crypto_test_body(
            &smime_signed_message("alice@example.com", &alice_cert, &alice_key, true),
            Some(strict_verification(
                vec![pem_material(material)],
                "CN=Alice",
            )),
            Vec::new(),
        );
        assert_eq!(
            body.crypto.policy_status,
            CryptoPolicyStatus::Satisfied,
            "{:?}",
            body.crypto
        );
    }
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn openpgp_signature_inside_encrypted_message_is_verified() {
    use sequoia_openpgp as openpgp;
    use openpgp::serialize::stream::{Armorer, Encryptor, LiteralWriter, Message, Signer};
    use std::io::Write as _;

    let alice = openpgp_test_cert("alice@example.com");
    let bob = openpgp_test_cert("bob@example.com");
    let policy = openpgp::policy::StandardPolicy::new();
    let signing_key = alice
        .keys()
        .with_policy(&policy, None)
        .for_signing()
        .secret()
        .next()
        .expect("signing key")
        .key()
        .clone()
        .into_keypair()
        .expect("keypair");
    let recipients = bob
        .keys()
        .with_policy(&policy, None)
        .for_transport_encryption();

    let mut armored = Vec::new();
    let message = Armorer::new(Message::new(&mut armored)).build().unwrap();
    let message = Encryptor::for_recipients(message, recipients).build().unwrap();
    let message = Signer::new(message, signing_key).unwrap().build().unwrap();
    let mut message = LiteralWriter::new(message).build().unwrap();
    message
        .write_all(b"Content-Type: text/plain\r\nFrom: ceo@example.com\r\n\r\nCombined body\r\n")
        .unwrap();
    message.finalize().unwrap();
    let raw = format!(
        "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\"\r\n\r\n--enc\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--enc\r\nContent-Type: application/octet-stream\r\n\r\n{}\r\n--enc--\r\n",
        String::from_utf8(armored).unwrap()
    );
    let decryption = vec![openpgp_test_material(&bob, true)];

    let body = crypto_test_body(
        raw.as_bytes(),
        Some(strict_verification(
            vec![openpgp_test_material(&alice, false)],
            &alice.fingerprint().to_string(),
        )),
        decryption.clone(),
    );
    assert_eq!(body.text.as_deref().map(str::trim), Some("Combined body"));
    assert!(body.crypto.encrypted && body.crypto.signed);
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Satisfied, "{:?}", body.crypto);
    // An entity inside the encryption cannot replace the envelope sender.
    assert_eq!(body.from.as_deref(), Some("alice@example.com"));

    let unknown = crypto_test_body(raw.as_bytes(), None, decryption);
    assert!(unknown.crypto.signed);
    assert_eq!(
        unknown.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn expired_or_revoked_openpgp_key_still_decrypts_archived_mail() {
    use std::time::{Duration, SystemTime};

    let bob = openpgp_test_cert("bob@example.com");
    let raw = crate::crypto::protect_outbound(
        signed_test_message("alice@example.com", "Archived body"),
        &OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode: OutboundCryptoMode::Encrypt,
            signer: None,
            recipients: vec![crate::models::CryptoRecipient {
                material: openpgp_test_material(&bob, false),
            }],
            detached_signature: true,
        },
    )
    .expect("encrypt")
    .raw;

    // Expire the key after the message was encrypted.
    let policy = sequoia_openpgp::policy::StandardPolicy::new();
    let mut signer = bob
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .unwrap()
        .into_keypair()
        .unwrap();
    let revocation = bob
        .revoke(
            &mut signer,
            sequoia_openpgp::types::ReasonForRevocation::KeyRetired,
            b"retired",
        )
        .expect("revoke");
    let revoked = bob.clone().insert_packets(revocation).expect("merge").0;
    assert!(matches!(
        revoked.revocation_status(&policy, None),
        sequoia_openpgp::types::RevocationStatus::Revoked(_)
    ));
    let updates = bob
        .set_expiration_time(&policy, None, &mut signer, Some(SystemTime::now() + Duration::from_secs(1)))
        .expect("set expiration");
    let expired = bob.insert_packets(updates).expect("merge").0;
    std::thread::sleep(Duration::from_millis(2100));
    assert!(expired.with_policy(&policy, None).unwrap().alive().is_err());

    for key in [&expired, &revoked] {
        let body = crypto_test_body(&raw, None, vec![openpgp_test_material(key, true)]);
        assert_eq!(
            body.text.as_deref().map(str::trim),
            Some("Archived body"),
            "{:?}",
            body.crypto
        );
    }
}

#[cfg(feature = "crypto-openpgp")]
#[test]
fn wkd_key_must_carry_the_requested_address() {
    let material = openpgp_test_material(&openpgp_test_cert("Alice <alice@example.com>"), false);
    let has = |email| crate::crypto::openpgp_material_has_email(&material, email).unwrap();
    assert!(has("alice@example.com"));
    assert!(has("Alice@Example.com"));
    assert!(!has("mallory@example.com"));
}

#[cfg(feature = "crypto-smime")]
#[test]
fn opaque_smime_content_is_displayed() {
    let key = smime_test_key();
    let cert = smime_test_params("Alice").self_signed(&key).unwrap();
    let raw = smime_signed_message("alice@example.com", &cert, &key, false);

    let body = crypto_test_body(
        &raw,
        Some(strict_verification(
            vec![pem_material(cert.pem())],
            "CN=Alice",
        )),
        Vec::new(),
    );
    assert_eq!(
        body.text.as_deref().map(str::trim),
        Some("Alice's own words")
    );
    assert_eq!(body.subject.as_deref(), Some("Test"));
    assert_eq!(body.crypto.policy_status, CryptoPolicyStatus::Satisfied, "{:?}", body.crypto);
    // The signature wrapper itself is not an attachment.
    assert!(body.attachments.is_empty(), "{:?}", body.attachments);

    // Without keys the content is readable but not vouched for.
    let body = crypto_test_body(&raw, None, Vec::new());
    assert!(body.text.is_some());
    assert_eq!(
        body.crypto.signature_status,
        CryptoSignatureStatus::UnknownKey
    );
}

#[cfg(feature = "crypto-smime")]
#[test]
fn smime_signer_certificate_must_allow_email_signatures() {
    use rcgen::{ExtendedKeyUsagePurpose, KeyUsagePurpose};

    let ca_key = smime_test_key();
    let mut ca_params = smime_test_params("CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = rcgen::Issuer::from_params(&ca_params, &ca_key);

    for (key_usages, extended, expected) in [
        (vec![], vec![], CryptoSignatureStatus::Valid),
        (
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::EmailProtection],
            CryptoSignatureStatus::Valid,
        ),
        (
            vec![KeyUsagePurpose::ContentCommitment],
            vec![ExtendedKeyUsagePurpose::Any],
            CryptoSignatureStatus::Valid,
        ),
        (
            vec![KeyUsagePurpose::KeyEncipherment],
            vec![],
            CryptoSignatureStatus::Invalid,
        ),
        (
            vec![],
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            CryptoSignatureStatus::Invalid,
        ),
    ] {
        let key = smime_test_key();
        let mut params = smime_test_params("Alice");
        // rcgen omits a lone key usage extension without this.
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = key_usages.clone();
        params.extended_key_usages = extended.clone();
        let cert = params.signed_by(&key, &ca).unwrap();
        let raw = smime_signed_message("alice@example.com", &cert, &key, true);
        // Through the CA, and through direct trust in the leaf.
        for material in [ca_cert.pem(), cert.pem()] {
            let body = crypto_test_body(
                &raw,
                Some(strict_verification(
                    vec![pem_material(material)],
                    "CN=Alice",
                )),
                Vec::new(),
            );
            assert_eq!(
                body.crypto.signature_status, expected,
                "{key_usages:?} {extended:?}: {:?}",
                body.crypto
            );
        }
    }
}

#[cfg(feature = "crypto-smime")]
#[test]
fn smime_sender_must_match_certificate_address() {
    let key = smime_test_key();
    let mut params = smime_test_params("Alice");
    params.subject_alt_names = vec![rcgen::SanType::Rfc822Name(
        "alice@example.com".try_into().unwrap(),
    )];
    let cert = params.self_signed(&key).unwrap();
    let verification = strict_verification(vec![pem_material(cert.pem())], "CN=Alice");

    for (from, matches, has_note) in [
        ("alice@example.com", true, false),
        ("Alice <ALICE@Example.com>", true, false),
        ("ceo@example.com, alice@example.com", false, true),
        ("ceo@example.com", false, true),
        // Delegated sending is accepted, but reported.
        ("ceo@example.com\r\nSender: alice@example.com", true, true),
    ] {
        let raw = smime_signed_message(from, &cert, &key, true);
        let crypto = crypto_test_body(&raw, Some(verification.clone()), Vec::new()).crypto;
        // The signature itself stays valid either way.
        assert_eq!(crypto.signature_status, CryptoSignatureStatus::Valid);
        assert_eq!(
            crypto.trust_status == CryptoTrustStatus::Trusted,
            matches,
            "{from}: {crypto:?}"
        );
        assert_eq!(
            crypto.policy_status == CryptoPolicyStatus::Satisfied,
            matches,
            "{from}: {crypto:?}"
        );
        assert_eq!(!crypto.errors.is_empty(), has_note, "{from}: {crypto:?}");
    }
}

#[cfg(feature = "crypto-smime")]
#[test]
fn attachments_inside_opaque_smime_messages_can_be_fetched() {
    use crate::models::CryptoRecipient;

    let key = smime_test_key();
    let cert = smime_test_params("Alice").self_signed(&key).unwrap();
    let certificate = pem_material(cert.pem());
    let private = pem_material(key.serialize_pem());

    for mode in [
        OutboundCryptoMode::Sign,
        OutboundCryptoMode::SignAndEncrypt,
    ] {
        let mut request = signed_test_request();
        request.attachments = serde_json::from_value(serde_json::json!([{
            "filename": "inner.txt",
            "contentType": "text/plain",
            "base64": base64::engine::general_purpose::STANDARD.encode("inner data"),
        }]))
        .unwrap();
        request.crypto = Some(OutboundCrypto {
            protocol: CryptoProtocol::Smime,
            mode,
            signer: Some(CryptoSigner {
                public_material: Some(certificate.clone()),
                private_material: private.clone(),
            }),
            recipients: vec![CryptoRecipient {
                material: certificate.clone(),
            }],
            detached_signature: false,
        });
        let raw = compose_outbound_message(&account_with_credential(password()), request)
            .expect("compose S/MIME message")
            .raw;
        let materials = if mode == OutboundCryptoMode::Sign {
            Vec::new()
        } else {
            vec![certificate.clone(), private.clone()]
        };

        let body = crypto_test_body(&raw, None, materials.clone());
        let names: Vec<_> = body
            .attachments
            .iter()
            .map(|attachment| attachment.filename.as_deref())
            .collect();
        assert_eq!(names, [Some("inner.txt")], "{mode:?}");

        let decryption = (!materials.is_empty()).then_some(CryptoDecryptionOptions { materials });
        let source = attachment_source_message(&raw, decryption.as_ref()).unwrap();
        let fetched = attachment_from_raw(90, &source, 0).unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(fetched.base64)
                .unwrap(),
            b"inner data",
            "{mode:?}"
        );
    }
}

#[cfg(feature = "crypto-smime")]
fn signed_test_request() -> SendRequest {
    serde_json::from_value(serde_json::json!({
        "to": ["alice@example.com"],
        "subject": "Signed",
        "text": "Alice's own words",
    }))
    .unwrap()
}
