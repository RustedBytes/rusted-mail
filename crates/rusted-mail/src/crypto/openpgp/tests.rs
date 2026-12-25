#![allow(clippy::manual_let_else, clippy::needless_pass_by_value)]

use super::*;
use sequoia_openpgp::cert::prelude::CertBuilder;
use sequoia_openpgp::serialize::SerializeInto;

fn verify_status(raw: &[u8], verification: &CryptoVerificationOptions) -> MessageCryptoStatus {
    verify_raw(raw, verification).status
}

fn raw_message() -> Vec<u8> {
    b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Crypto\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n".to_vec()
}

fn wrap_as_openpgp_attachment(protected: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(
            b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Attached OpenPGP\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
        );
    raw.extend_from_slice(b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nEncrypted message attached.\r\n");
    raw.extend_from_slice(b"--outer\r\n");
    raw.extend_from_slice(protected);
    if !raw.ends_with(b"\r\n") {
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"--outer--\r\n");
    raw
}

fn generated_material(user_id: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    let (cert, _) = CertBuilder::general_purpose(Some(user_id))
        .generate()
        .expect("generate test OpenPGP cert");
    cert_material(cert, None)
}

fn encrypted_material(user_id: &str, passphrase: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    let (cert, _) = CertBuilder::general_purpose(Some(user_id))
        .set_password(Some(passphrase.into()))
        .generate()
        .expect("generate encrypted test OpenPGP cert");
    cert_material(cert, Some(passphrase.to_string()))
}

fn cert_material(
    cert: sq::Cert,
    private_passphrase: Option<String>,
) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    let public = String::from_utf8(cert.armored().to_vec().expect("armor public cert"))
        .expect("public cert is utf8 armor");
    let private = String::from_utf8(
        cert.as_tsk()
            .armored()
            .to_vec()
            .expect("armor private cert"),
    )
    .expect("private cert is utf8 armor");

    (
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Armored,
            value: public,
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Armored,
            value: private,
            passphrase: private_passphrase,
        },
    )
}

fn crypto(mode: OutboundCryptoMode) -> (OutboundCrypto, CryptoKeyMaterial) {
    let (public, private) = generated_material("alice@example.com");
    (
        OutboundCrypto {
            protocol: CryptoProtocol::Openpgp,
            mode,
            signer: Some(crate::models::CryptoSigner {
                public_material: Some(public.clone()),
                private_material: private,
            }),
            recipients: vec![crate::models::CryptoRecipient {
                material: public.clone(),
            }],
            detached_signature: true,
        },
        public,
    )
}

#[test]
fn signs_pgp_mime_and_verifies_with_supplied_cert() {
    let (crypto, public) = crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign message");
    let text = String::from_utf8(protected.raw.clone()).expect("signed message is utf8");

    assert!(text.contains("Subject: Crypto"));
    assert!(text.contains("Content-Type: multipart/signed"));
    assert!(text.contains("application/pgp-signature"));
    assert!(text.contains("-----BEGIN PGP SIGNATURE-----"));

    let expected_fingerprint = parse_cert(&public)
        .expect("parse public cert")
        .fingerprint();
    let verification = CryptoVerificationOptions {
        materials: vec![public],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };
    let status = verify_status(&protected.raw, &verification);
    assert_eq!(status.signature_status, CryptoSignatureStatus::Valid);
    assert!(
        status
            .signer_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&expected_fingerprint.to_string())),
        "{status:?}"
    );
}

#[test]
fn verifies_pgp_mime_attached_as_nested_part() {
    let (crypto, public) = crypto(OutboundCryptoMode::Sign);
    let protected = protect(raw_message(), &crypto).expect("sign message");
    let wrapped = wrap_as_openpgp_attachment(&protected.raw);

    assert!(contains_signed_message(&wrapped));

    let verified = verify_raw(
        &wrapped,
        &CryptoVerificationOptions {
            materials: vec![public],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(
        verified.status.signature_status,
        CryptoSignatureStatus::Valid
    );
    assert!(!verified.covers_message);
}

#[test]
fn reports_unknown_key_for_valid_signature_without_matching_cert() {
    let (crypto, _) = crypto(OutboundCryptoMode::Sign);
    let (other_public, _) = generated_material("bob@example.com");
    let protected = protect(raw_message(), &crypto).expect("sign message");

    let verification = CryptoVerificationOptions {
        materials: vec![other_public],
        trusted_signer_ids: Vec::new(),
        rejected_signer_ids: Vec::new(),
        require_signed: false,
        require_valid_signature: false,
        require_trusted_signer: false,
    };
    let status = verify_status(&protected.raw, &verification);
    assert_eq!(status.signature_status, CryptoSignatureStatus::UnknownKey);
}

#[test]
fn reports_invalid_for_tampered_pgp_mime_signature() {
    let (crypto, public) = crypto(OutboundCryptoMode::Sign);
    let mut protected = protect(raw_message(), &crypto).expect("sign message").raw;
    let index = find_bytes(&protected, b"hello").expect("signed content");
    protected[index..index + 5].copy_from_slice(b"hullo");

    let verification = CryptoVerificationOptions {
        materials: vec![public],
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
fn signs_pgp_mime_with_encrypted_private_key_material() {
    let (public, private) = encrypted_material("encrypted@example.com", "secret");
    let crypto = OutboundCrypto {
        protocol: CryptoProtocol::Openpgp,
        mode: OutboundCryptoMode::Sign,
        signer: Some(crate::models::CryptoSigner {
            public_material: Some(public.clone()),
            private_material: private,
        }),
        recipients: Vec::new(),
        detached_signature: true,
    };
    let protected = protect(raw_message(), &crypto).expect("sign encrypted-key message");

    let status = verify_status(
        &protected.raw,
        &CryptoVerificationOptions {
            materials: vec![public],
            trusted_signer_ids: Vec::new(),
            rejected_signer_ids: Vec::new(),
            require_signed: false,
            require_valid_signature: false,
            require_trusted_signer: false,
        },
    );

    assert_eq!(status.signature_status, CryptoSignatureStatus::Valid);
}

#[test]
fn encrypted_pgp_private_key_with_wrong_passphrase_fails_closed() {
    let (public, mut private) = encrypted_material("encrypted@example.com", "secret");
    private.passphrase = Some("wrong".to_string());
    let crypto = OutboundCrypto {
        protocol: CryptoProtocol::Openpgp,
        mode: OutboundCryptoMode::Sign,
        signer: Some(crate::models::CryptoSigner {
            public_material: Some(public),
            private_material: private,
        }),
        recipients: Vec::new(),
        detached_signature: true,
    };

    let error = match protect(raw_message(), &crypto) {
        Ok(_) => panic!("encrypted OpenPGP key unexpectedly accepted with wrong passphrase"),
        Err(error) => error,
    };

    assert!(matches!(error, MailJniError::Crypto(_)));
}

#[test]
fn encrypted_pgp_private_key_without_passphrase_fails_closed() {
    let (public, mut private) = encrypted_material("encrypted@example.com", "secret");
    private.passphrase = None;
    let crypto = OutboundCrypto {
        protocol: CryptoProtocol::Openpgp,
        mode: OutboundCryptoMode::Sign,
        signer: Some(crate::models::CryptoSigner {
            public_material: Some(public),
            private_material: private,
        }),
        recipients: Vec::new(),
        detached_signature: true,
    };

    let error = match protect(raw_message(), &crypto) {
        Ok(_) => panic!("encrypted OpenPGP key unexpectedly accepted without passphrase"),
        Err(error) => error,
    };

    assert!(matches!(error, MailJniError::Crypto(_)));
}

#[test]
fn read_bounded_rejects_output_over_the_cap_and_accepts_at_the_cap() {
    let data = [0u8; 10];

    let error = read_bounded(&mut data.as_slice(), 9, "test payload")
        .expect_err("over-cap read unexpectedly accepted");
    assert!(matches!(error, MailJniError::Crypto(_)), "{error:?}");
    assert!(error.to_string().contains("maximum supported size"));

    let ok = read_bounded(&mut data.as_slice(), 10, "test payload").expect("at-cap read");
    assert_eq!(ok, data);
}

#[test]
fn encrypts_pgp_mime() {
    let (mut crypto, _) = crypto(OutboundCryptoMode::Encrypt);
    crypto.signer = None;
    let protected = protect(raw_message(), &crypto).expect("encrypt message");
    let text = String::from_utf8(protected.raw).expect("encrypted message is utf8");

    assert!(text.contains("Subject: Crypto"));
    assert!(text.contains("Content-Type: multipart/encrypted"));
    assert!(text.contains("application/pgp-encrypted"));
    assert!(text.contains("-----BEGIN PGP MESSAGE-----"));
    assert!(!text.contains("hello\r\n"));
}

#[test]
fn decrypts_pgp_mime_attached_as_nested_part() {
    let (public, private) = generated_material("recipient@example.com");
    let crypto = OutboundCrypto {
        protocol: CryptoProtocol::Openpgp,
        mode: OutboundCryptoMode::Encrypt,
        signer: None,
        recipients: vec![crate::models::CryptoRecipient { material: public }],
        detached_signature: true,
    };
    let protected = protect(raw_message(), &crypto).expect("encrypt message");
    let wrapped = wrap_as_openpgp_attachment(&protected.raw);

    assert!(contains_encrypted_message(&wrapped));

    let decrypted = decrypt_raw(
        &wrapped,
        &CryptoDecryptionOptions {
            materials: vec![private],
        },
        None,
    )
    .expect("decrypt nested OpenPGP message");

    assert_eq!(decrypted.status.protocol, Some(CryptoProtocol::Openpgp));
    assert!(decrypted.status.encrypted);
    assert!(String::from_utf8(decrypted.raw).unwrap().contains("hello"));
}

#[test]
fn signs_then_encrypts_pgp_mime() {
    let (crypto, _) = crypto(OutboundCryptoMode::SignAndEncrypt);
    let protected = protect(raw_message(), &crypto).expect("sign and encrypt message");
    let text = String::from_utf8(protected.raw).expect("encrypted message is utf8");

    assert!(text.contains("Content-Type: multipart/encrypted"));
    assert!(text.contains("-----BEGIN PGP MESSAGE-----"));
    assert!(!text.contains("-----BEGIN PGP SIGNATURE-----"));
    assert!(!text.contains("hello\r\n"));
}
