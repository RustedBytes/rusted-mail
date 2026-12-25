// S/MIME: openssl.

#[test]
fn decrypts_openssl_smime_enveloped_data_fixture_when_available() {
    if !openssl_available() {
        eprintln!("skipping OpenSSL S/MIME fixture test: openssl executable not found");
        return;
    }

    let dir = TestTempDir::new("openssl-smime-inbound");
    let (cert, private_key) = generated_material("openssl-recipient.example");
    let cert_path = dir.path("cert.pem");
    let key_path = dir.path("key.pem");
    let plain_path = dir.path("plain.txt");
    let encrypted_path = dir.path("encrypted.eml");
    fs::write(&cert_path, &cert.value).expect("write cert");
    fs::write(&key_path, &private_key.value).expect("write key");
    fs::write(&plain_path, b"OpenSSL encrypted body\n").expect("write plain text");

    let output = Command::new("openssl")
        .arg("smime")
        .arg("-encrypt")
        .arg("-aes128")
        .arg("-outform")
        .arg("SMIME")
        .arg("-in")
        .arg(&plain_path)
        .arg("-out")
        .arg(&encrypted_path)
        .arg(&cert_path)
        .output()
        .expect("run openssl smime encrypt");
    assert_openssl_success(output, "openssl smime -encrypt");

    let encrypted = fs::read(&encrypted_path).expect("read encrypted fixture");
    let decrypted = decrypt_raw(
        &encrypted,
        &CryptoDecryptionOptions {
            materials: vec![cert, private_key],
        },
    )
    .expect("decrypt OpenSSL S/MIME enveloped-data");

    assert!(
        decrypted
            .status
            .errors
            .iter()
            .any(|error| error.contains("no integrity protection")),
        "{:?}",
        decrypted.status
    );

    assert!(
        String::from_utf8(decrypted.raw)
            .unwrap()
            .contains("OpenSSL encrypted body")
    );
}

#[test]
fn openssl_decrypts_generated_smime_output_when_available() {
    if !openssl_available() {
        eprintln!("skipping OpenSSL S/MIME output test: openssl executable not found");
        return;
    }
    if !openssl_supports_auth_enveloped_data() {
        eprintln!(
            "skipping OpenSSL S/MIME output test: local openssl cannot decrypt AuthEnvelopedData"
        );
        return;
    }

    let dir = TestTempDir::new("openssl-smime-outbound");
    let (cert, private_key) = generated_material("openssl-outbound.example");
    let cert_path = dir.path("cert.pem");
    let key_path = dir.path("key.pem");
    let encrypted_path = dir.path("encrypted.eml");
    let decrypted_path = dir.path("decrypted.eml");
    fs::write(&cert_path, &cert.value).expect("write cert");
    fs::write(&key_path, &private_key.value).expect("write key");

    let mut crypto = smime_crypto_with_material(
        OutboundCryptoMode::Encrypt,
        cert.clone(),
        private_key.clone(),
    );
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt S/MIME message");
    fs::write(&encrypted_path, &protected.raw).expect("write generated S/MIME message");

    let output = Command::new("openssl")
        .arg("cms")
        .arg("-decrypt")
        .arg("-inform")
        .arg("SMIME")
        .arg("-in")
        .arg(&encrypted_path)
        .arg("-recip")
        .arg(&cert_path)
        .arg("-inkey")
        .arg(&key_path)
        .arg("-out")
        .arg(&decrypted_path)
        .output()
        .expect("run openssl cms decrypt");
    assert_openssl_success(output, "openssl cms -decrypt");

    let decrypted = fs::read_to_string(&decrypted_path).expect("read OpenSSL decrypted output");
    assert!(decrypted.contains("hello"));
    assert!(decrypted.contains("Content-Type: text/plain"));
}

#[test]
fn verifies_openssl_signed_smime_when_available() {
    if !openssl_available() {
        eprintln!("skipping OpenSSL S/MIME signed input test: openssl executable not found");
        return;
    }

    let dir = TestTempDir::new("openssl-smime-signed-inbound");
    let (cert, private_key) = generated_material("openssl-signer.example");
    let cert_path = dir.path("cert.pem");
    let key_path = dir.path("key.pem");
    let plain_path = dir.path("plain.eml");
    let signed_path = dir.path("signed.eml");
    fs::write(&cert_path, &cert.value).expect("write cert");
    fs::write(&key_path, &private_key.value).expect("write key");
    fs::write(&plain_path, raw_message()).expect("write plain message");

    let output = Command::new("openssl")
        .arg("smime")
        .arg("-sign")
        .arg("-nodetach")
        .arg("-outform")
        .arg("SMIME")
        .arg("-signer")
        .arg(&cert_path)
        .arg("-inkey")
        .arg(&key_path)
        .arg("-in")
        .arg(&plain_path)
        .arg("-out")
        .arg(&signed_path)
        .output()
        .expect("run openssl smime sign");
    assert_openssl_success(output, "openssl smime -sign");

    let signed = fs::read(&signed_path).expect("read OpenSSL signed output");
    let status = verify_status(
        &signed,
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
fn openssl_verifies_generated_smime_signature_when_available() {
    if !openssl_available() {
        eprintln!("skipping OpenSSL S/MIME signed output test: openssl executable not found");
        return;
    }

    let dir = TestTempDir::new("openssl-smime-signed-outbound");
    let (cert, private_key) = generated_material("openssl-verify.example");
    let cert_path = dir.path("cert.pem");
    let signed_path = dir.path("signed.eml");
    let verified_path = dir.path("verified.eml");
    fs::write(&cert_path, &cert.value).expect("write cert");

    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert, private_key);
    let protected = protect(raw_message(), &crypto).expect("sign S/MIME message");
    fs::write(&signed_path, &protected.raw).expect("write generated signed S/MIME message");

    let output = Command::new("openssl")
        .arg("smime")
        .arg("-verify")
        .arg("-noverify")
        .arg("-inform")
        .arg("SMIME")
        .arg("-in")
        .arg(&signed_path)
        .arg("-out")
        .arg(&verified_path)
        .output()
        .expect("run openssl smime verify");
    assert_openssl_success(output, "openssl smime -verify");

    let verified = fs::read_to_string(&verified_path).expect("read OpenSSL verified output");
    assert!(verified.contains("hello"));
    assert!(verified.contains("Content-Type: text/plain"));
}

