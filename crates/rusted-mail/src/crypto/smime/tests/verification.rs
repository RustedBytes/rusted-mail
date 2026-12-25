// S/MIME: verification.

#[test]
fn rejects_signing_with_certificate_that_does_not_match_private_key() {
    let (cert, _) = generated_material("cert-owner.example");
    let (_, other_private_key) = generated_material("other-key.example");
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert, other_private_key);

    let error = match protect(raw_message(), &crypto) {
        Ok(_) => panic!("mismatched S/MIME key and certificate unexpectedly accepted"),
        Err(error) => error,
    };

    assert!(matches!(error, MailJniError::Crypto(_)), "{error:?}");
    assert!(
        error
            .to_string()
            .contains("does not match signer certificate"),
        "{error}"
    );
}

#[test]
fn parses_pem_and_der_certificates() {
    let (cert, _) = generated_material("parser.example");
    parse_certificate(&cert).expect("parse pem cert");
    let der = material_bytes(&cert).expect("pem to der");
    let der_material = CryptoKeyMaterial {
        format: CryptoKeyFormat::DerBase64,
        value: base64::engine::general_purpose::STANDARD.encode(der),
        passphrase: None,
    };
    parse_certificate(&der_material).expect("parse der cert");
}

#[test]
fn smime_verification_result_requires_every_signer_to_verify() {
    let result: VerificationResult = serde_json::from_value(serde_json::json!({
        "signers": [
            {
                "verified": true,
                "subject": "CN=Alice",
                "error": null,
            },
            {
                "verified": false,
                "subject": "CN=Bob",
                "error": "signature verification failed",
            },
        ],
    }))
    .expect("deserialize verification result");

    let status = if result.all_verified() {
        verified_smime_status(&[], &result)
    } else {
        failed_signer_status(&[], &result.signers)
    };

    assert_eq!(status.signature_status, CryptoSignatureStatus::Invalid);
    assert_eq!(
        status.signer_ids,
        vec!["CN=Alice".to_string(), "CN=Bob".to_string()]
    );
    assert!(
        status
            .errors
            .iter()
            .any(|error| error.contains("signature verification failed"))
    );
}

#[test]
fn smime_verification_result_keeps_unknown_key_for_signer_failures() {
    let signers: Vec<SignerResult> = serde_json::from_value(serde_json::json!([
        {
            "verified": false,
            "subject": "CN=Missing",
            "error": "no trust anchors provided",
        }
    ]))
    .expect("deserialize signer results");

    let status = failed_signer_status(&[], &signers);

    assert_eq!(status.signature_status, CryptoSignatureStatus::UnknownKey);
    assert_eq!(status.signer_ids, vec!["CN=Missing".to_string()]);
}

#[test]
fn signs_smime_and_verifies_with_supplied_trust_anchor() {
    let (mut crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    crypto.detached_signature = true;
    let protected = protect(raw_message(), &crypto).expect("sign S/MIME message");
    let text = String::from_utf8(protected.raw.clone()).expect("signed message is utf8");

    assert!(text.contains("Subject: S/MIME"));
    assert!(text.contains("multipart/signed"));
    assert!(text.contains("application/pkcs7-signature"));
    assert!(protected.status.signed);
    assert!(!protected.status.encrypted);

    let verification = CryptoVerificationOptions {
        materials: vec![cert],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };
    let status = verify_status(&protected.raw, &verification);

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Valid,
        "{status:?}"
    );
    assert!(!status.signer_ids.is_empty());
}

#[test]
fn verifies_smime_signature_attached_as_nested_part() {
    let (mut crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    crypto.detached_signature = true;
    let protected = protect(raw_message(), &crypto).expect("sign S/MIME message");
    let wrapped = wrap_as_smime_attachment(&protected.raw);

    assert!(contains_signed_data(&wrapped));

    let verified = verify_raw(
        &wrapped,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        verified.status.signature_status,
        CryptoSignatureStatus::Valid,
        "{:?}",
        verified.status
    );
    assert!(!verified.covers_message);
}

#[test]
fn signs_opaque_smime_and_verifies_with_supplied_trust_anchor() {
    let (crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign opaque S/MIME message");
    let text = String::from_utf8(protected.raw.clone()).expect("signed message is utf8");

    assert!(text.contains("Subject: S/MIME"));
    assert!(text.contains("application/pkcs7-mime"));
    assert!(text.contains("smime-type=signed-data"));
    assert!(!text.contains("multipart/signed"));
    assert!(protected.status.signed);
    assert!(!protected.status.encrypted);

    let verification = CryptoVerificationOptions {
        materials: vec![cert],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };
    let status = verify_status(&protected.raw, &verification);

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Valid,
        "{status:?}"
    );
    assert!(!status.signer_ids.is_empty());
}

#[test]
fn verifies_opaque_smime_signature_attached_as_nested_part() {
    let (crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign opaque S/MIME message");
    let wrapped = wrap_as_smime_attachment(&protected.raw);

    assert!(contains_signed_data(&wrapped));

    let verified = verify_raw(
        &wrapped,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        verified.status.signature_status,
        CryptoSignatureStatus::Valid,
        "{:?}",
        verified.status
    );
    assert!(!verified.covers_message);
}

#[test]
fn smime_verification_reports_certificate_sha256_signer_id() {
    let (crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign opaque S/MIME message");

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Valid,
        "{status:?}"
    );
    assert!(
        status.signer_ids.iter().any(|id| {
            id.strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.chars().all(|ch| ch.is_ascii_hexdigit()))
        }),
        "{status:?}"
    );
}

#[test]
fn smime_trust_status_accepts_certificate_sha256_signer_id() {
    let (crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign opaque S/MIME message");
    let verification = CryptoVerificationOptions {
        materials: vec![cert.clone()],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };
    let status = verify_status(&protected.raw, &verification);
    let fingerprint = status
        .signer_ids
        .iter()
        .find(|id| id.starts_with("sha256:"))
        .expect("S/MIME certificate fingerprint signer id")
        .clone();

    let trusted_status = crate::crypto::inspect_raw_message_crypto(
        &protected.raw,
        Some(&CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: vec![fingerprint],
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        }),
    );

    assert_eq!(
        trusted_status.signature_status,
        CryptoSignatureStatus::Valid
    );
    assert_eq!(trusted_status.trust_status, CryptoTrustStatus::Trusted);
}

#[test]
fn signs_opaque_smime_with_p256_key() {
    let (cert, private_key) = generated_ec_material("p256.example", &rcgen::PKCS_ECDSA_P256_SHA256);
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert.clone(), private_key);
    let protected = protect(raw_message(), &crypto).expect("sign opaque P-256 S/MIME message");
    let text = String::from_utf8(protected.raw.clone()).expect("signed message is utf8");

    assert!(text.contains("application/pkcs7-mime"));
    assert!(text.contains("smime-type=signed-data"));

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Valid,
        "{status:?}"
    );
}

#[test]
fn signs_detached_smime_with_p384_key() {
    let (cert, private_key) = generated_ec_material("p384.example", &rcgen::PKCS_ECDSA_P384_SHA384);
    let mut crypto =
        smime_crypto_with_material(OutboundCryptoMode::Sign, cert.clone(), private_key);
    crypto.detached_signature = true;
    let protected = protect(raw_message(), &crypto).expect("sign detached P-384 S/MIME message");
    let text = String::from_utf8(protected.raw.clone()).expect("signed message is utf8");

    assert!(text.contains("multipart/signed"));
    assert!(text.contains("micalg=sha-384"));

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Valid,
        "{status:?}"
    );
}

#[test]
fn rejects_expired_direct_leaf_smime_signer_certificate() {
    let (cert, private_key) = expired_material("expired.example");
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert.clone(), private_key);
    let protected = protect(raw_message(), &crypto).expect("sign expired-cert S/MIME message");

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Invalid,
        "{status:?}"
    );
    assert!(
        status
            .errors
            .iter()
            .any(|error| error.contains("certificate is expired")),
        "{status:?}"
    );
}

#[test]
fn rejects_not_yet_valid_direct_leaf_smime_signer_certificate() {
    let (cert, private_key) = future_material("future.example");
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert.clone(), private_key);
    let protected = protect(raw_message(), &crypto).expect("sign future-cert S/MIME message");

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::Invalid,
        "{status:?}"
    );
    assert!(
        status
            .errors
            .iter()
            .any(|error| error.contains("certificate is not yet valid")),
        "{status:?}"
    );
}

#[test]
fn reports_invalid_for_tampered_smime_signature() {
    let (mut crypto, cert, _) = smime_crypto(OutboundCryptoMode::Sign);
    crypto.detached_signature = true;
    let mut protected = protect(raw_message(), &crypto)
        .expect("sign S/MIME message")
        .raw;
    let index = find_bytes(&protected, b"hello").expect("signed content");
    protected[index..index + 5].copy_from_slice(b"hullo");
    let verification = CryptoVerificationOptions {
        materials: vec![cert],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };

    let status = verify_status(&protected, &verification);

    assert_eq!(status.signature_status, CryptoSignatureStatus::Invalid);
}

#[test]
fn reports_unknown_key_for_smime_signature_without_matching_anchor() {
    let (crypto, _, _) = smime_crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign S/MIME message");
    let (other_cert, _) = generated_material("other.example");
    let verification = CryptoVerificationOptions {
        materials: vec![other_cert],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };

    let status = verify_status(&protected.raw, &verification);

    assert_eq!(
        status.signature_status,
        CryptoSignatureStatus::UnknownKey,
        "{status:?}"
    );
}

#[test]
fn verifies_ca_issued_smime_with_supplied_leaf_certificate() {
    let (leaf_cert, leaf_key, ca_cert) = ca_issued_material("leaf.example");
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, leaf_cert.clone(), leaf_key);
    let protected = protect(raw_message(), &crypto).expect("sign CA-issued S/MIME message");

    let leaf_status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![leaf_cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );
    assert_eq!(
        leaf_status.signature_status,
        CryptoSignatureStatus::Valid,
        "{leaf_status:?}"
    );

    let ca_status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![ca_cert],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );
    assert_eq!(
        ca_status.signature_status,
        CryptoSignatureStatus::Valid,
        "{ca_status:?}"
    );
}


#[test]
fn only_ca_certificates_and_v1_roots_are_trust_anchors() {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };

    fn params(name: &str, is_ca: IsCa, key_usages: Vec<KeyUsagePurpose>) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = is_ca;
        params.key_usages = key_usages;
        params
    }
    fn is_anchor(der: &[u8]) -> bool {
        verification::is_trust_anchor(&Certificate::from_der(der).expect("parse certificate"))
    }
    // rcgen only writes version 3, so patch the version field.
    fn as_v1(der: &[u8]) -> Vec<u8> {
        let mut der = der.to_vec();
        let version = der
            .windows(5)
            .position(|bytes| bytes == [0xa0, 3, 2, 1, 2])
            .expect("version field");
        der[version + 4] = 0;
        der
    }

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = || IsCa::Ca(BasicConstraints::Unconstrained);
    let self_signed = |is_ca, usages| params("Root", is_ca, usages).self_signed(&key).unwrap();

    assert!(is_anchor(self_signed(ca(), vec![]).der()));
    assert!(is_anchor(
        self_signed(ca(), vec![KeyUsagePurpose::KeyCertSign]).der()
    ));
    assert!(!is_anchor(
        self_signed(ca(), vec![KeyUsagePurpose::DigitalSignature]).der()
    ));

    let plain = self_signed(IsCa::NoCa, vec![]);
    assert!(!is_anchor(plain.der()));
    assert!(is_anchor(&as_v1(plain.der())));

    let root = params("Root", ca(), vec![]);
    let issued = params("Leaf", IsCa::NoCa, vec![])
        .signed_by(&key, &Issuer::from_params(&root, &key))
        .unwrap();
    assert!(!is_anchor(&as_v1(issued.der())));
}
