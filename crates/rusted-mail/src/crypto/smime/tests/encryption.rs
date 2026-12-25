// S/MIME: encryption.

#[test]
fn encrypts_smime_message() {
    let (mut crypto, _, _) = smime_crypto(OutboundCryptoMode::Encrypt);
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt S/MIME message");
    let text = String::from_utf8(protected.raw).expect("encrypted message is utf8");

    assert!(text.contains("Subject: S/MIME"));
    assert!(text.contains("application/pkcs7-mime"));
    assert!(
        text.contains("smime-type=authEnveloped-data")
            || text.contains("smime-type=enveloped-data")
    );
    assert!(!protected.status.signed);
    assert!(protected.status.encrypted);
}

#[test]
fn decrypts_smime_message_with_supplied_private_key() {
    let (mut crypto, cert, private_key) = smime_crypto(OutboundCryptoMode::Encrypt);
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt S/MIME message");

    let decrypted = decrypt_raw(
        &protected.raw,
        &CryptoDecryptionOptions {
            materials: vec![cert, private_key],
        },
    )
    .expect("decrypt S/MIME message");

    assert_eq!(decrypted.status.protocol, Some(CryptoProtocol::Smime));
    assert!(decrypted.status.encrypted);
    assert!(!decrypted.status.signed);
    // Authenticated encryption needs no warning.
    assert!(decrypted.status.errors.is_empty());
    assert!(String::from_utf8(decrypted.raw).unwrap().contains("hello"));
}

#[test]
fn decrypts_smime_message_attached_as_p7m_part() {
    let (mut crypto, cert, private_key) = smime_crypto(OutboundCryptoMode::Encrypt);
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt S/MIME message");
    let wrapped = wrap_as_smime_attachment(&protected.raw);

    assert!(contains_enveloped_data(&wrapped));

    let decrypted = decrypt_raw(
        &wrapped,
        &CryptoDecryptionOptions {
            materials: vec![cert, private_key],
        },
    )
    .expect("decrypt nested S/MIME message");

    assert_eq!(decrypted.status.protocol, Some(CryptoProtocol::Smime));
    assert!(decrypted.status.encrypted);
    assert!(String::from_utf8(decrypted.raw).unwrap().contains("hello"));
}

#[test]
fn decrypts_smime_message_with_p256_key_agreement() {
    let (cert, private_key) =
        generated_ec_material("p256-recipient.example", &rcgen::PKCS_ECDSA_P256_SHA256);
    let mut crypto = smime_crypto_with_material(
        OutboundCryptoMode::Encrypt,
        cert.clone(),
        private_key.clone(),
    );
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt P-256 S/MIME message");

    let decrypted = decrypt_raw(
        &protected.raw,
        &CryptoDecryptionOptions {
            materials: vec![cert, private_key],
        },
    )
    .expect("decrypt P-256 S/MIME message");

    assert_eq!(decrypted.status.protocol, Some(CryptoProtocol::Smime));
    assert!(decrypted.status.encrypted);
    assert!(String::from_utf8(decrypted.raw).unwrap().contains("hello"));
}

#[test]
fn decrypts_smime_message_with_p384_key_agreement() {
    let (cert, private_key) =
        generated_ec_material("p384-recipient.example", &rcgen::PKCS_ECDSA_P384_SHA384);
    let mut crypto = smime_crypto_with_material(
        OutboundCryptoMode::Encrypt,
        cert.clone(),
        private_key.clone(),
    );
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt P-384 S/MIME message");

    let decrypted = decrypt_raw(
        &protected.raw,
        &CryptoDecryptionOptions {
            materials: vec![cert, private_key],
        },
    )
    .expect("decrypt P-384 S/MIME message");

    assert_eq!(decrypted.status.protocol, Some(CryptoProtocol::Smime));
    assert!(decrypted.status.encrypted);
    assert!(String::from_utf8(decrypted.raw).unwrap().contains("hello"));
}

