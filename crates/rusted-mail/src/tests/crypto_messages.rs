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
