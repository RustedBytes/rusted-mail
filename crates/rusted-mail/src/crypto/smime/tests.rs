//! S/MIME interoperability and policy tests.

#![allow(clippy::manual_let_else, clippy::needless_pass_by_value)]

use super::*;

use crate::models::{CryptoRecipient, CryptoSigner};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

fn verify_status(raw: &[u8], verification: &CryptoVerificationOptions) -> MessageCryptoStatus {
    verify_raw(raw, verification).status
}

fn raw_message() -> Vec<u8> {
    b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: S/MIME\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n".to_vec()
}

fn wrap_as_smime_attachment(protected: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(
            b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Attached S/MIME\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n",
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

fn generated_material(common_name: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    use rcgen::{CertificateParams, DistinguishedName, DnType};
    use rsa::pkcs8::EncodePrivateKey;

    let key_pair = RcgenRsaSigningKey::generate();
    let mut params =
        CertificateParams::new(vec![common_name.to_string()]).expect("certificate params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    (
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: cert.pem(),
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: pem_block(
                "PRIVATE KEY",
                key_pair
                    .private_key
                    .to_pkcs8_der()
                    .expect("encode private key")
                    .as_bytes(),
            ),
            passphrase: None,
        },
    )
}

fn expired_material(common_name: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    validity_window_material(common_name, 2020, 1, 1, 2021, 1, 1)
}

fn future_material(common_name: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    validity_window_material(common_name, 4090, 1, 1, 4091, 1, 1)
}

fn validity_window_material(
    common_name: &str,
    not_before_year: i32,
    not_before_month: u8,
    not_before_day: u8,
    not_after_year: i32,
    not_after_month: u8,
    not_after_day: u8,
) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, date_time_ymd};
    use rsa::pkcs8::EncodePrivateKey;

    let key_pair = RcgenRsaSigningKey::generate();
    let mut params =
        CertificateParams::new(vec![common_name.to_string()]).expect("certificate params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.not_before = date_time_ymd(not_before_year, not_before_month, not_before_day);
    params.not_after = date_time_ymd(not_after_year, not_after_month, not_after_day);
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    (
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: cert.pem(),
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: pem_block(
                "PRIVATE KEY",
                key_pair
                    .private_key
                    .to_pkcs8_der()
                    .expect("encode private key")
                    .as_bytes(),
            ),
            passphrase: None,
        },
    )
}

fn ca_issued_material(
    common_name: &str,
) -> (CryptoKeyMaterial, CryptoKeyMaterial, CryptoKeyMaterial) {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer};
    use rsa::pkcs8::EncodePrivateKey;

    let ca_key = RcgenRsaSigningKey::generate();
    let mut ca_params =
        CertificateParams::new(vec!["test-ca.example".to_string()]).expect("CA params");
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "test-ca.example");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = RcgenRsaSigningKey::generate();
    let mut leaf_params =
        CertificateParams::new(vec![common_name.to_string()]).expect("leaf params");
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, common_name);
    leaf_params.distinguished_name = leaf_dn;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf cert");

    (
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: leaf_cert.pem(),
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: pem_block(
                "PRIVATE KEY",
                leaf_key
                    .private_key
                    .to_pkcs8_der()
                    .expect("encode leaf private key")
                    .as_bytes(),
            ),
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: ca_cert.pem(),
            passphrase: None,
        },
    )
}

fn encrypted_rsa_material(passphrase: &str) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};

    let (cert, private_key) = generated_material("encrypted.example");
    let key_der = material_bytes(&private_key).expect("private key bytes");
    let key = rsa::RsaPrivateKey::from_pkcs8_der(&key_der).expect("parse generated key");
    let encrypted = key
        .to_pkcs8_encrypted_der(passphrase.as_bytes())
        .expect("encrypt generated key");
    (
        cert,
        CryptoKeyMaterial {
            format: CryptoKeyFormat::DerBase64,
            value: base64::engine::general_purpose::STANDARD.encode(encrypted.as_bytes()),
            passphrase: Some(passphrase.to_string()),
        },
    )
}

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("mail-jni-{label}-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn openssl_supports_auth_enveloped_data() -> bool {
    // Generated encryption output is RFC 5083 AuthEnvelopedData (AES-GCM),
    // which LibreSSL (macOS system openssl) and OpenSSL 1.x cannot decrypt.
    Command::new("openssl")
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .is_some_and(|version| {
            version
                .strip_prefix("OpenSSL ")
                .and_then(|rest| rest.split('.').next())
                .and_then(|major| major.parse::<u32>().ok())
                .is_some_and(|major| major >= 3)
        })
}

fn assert_openssl_success(output: Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generated_ec_material(
    common_name: &str,
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> (CryptoKeyMaterial, CryptoKeyMaterial) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key_pair = KeyPair::generate_for(algorithm).expect("generate EC key pair");
    let mut params =
        CertificateParams::new(vec![common_name.to_string()]).expect("certificate params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    (
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: cert.pem(),
            passphrase: None,
        },
        CryptoKeyMaterial {
            format: CryptoKeyFormat::Pem,
            value: key_pair.serialize_pem(),
            passphrase: None,
        },
    )
}

fn smime_crypto(
    mode: OutboundCryptoMode,
) -> (OutboundCrypto, CryptoKeyMaterial, CryptoKeyMaterial) {
    let (cert, private_key) = generated_material("sender.example");
    let crypto = OutboundCrypto {
        protocol: CryptoProtocol::Smime,
        mode,
        signer: Some(CryptoSigner {
            public_material: Some(cert.clone()),
            private_material: private_key.clone(),
        }),
        recipients: vec![CryptoRecipient {
            material: cert.clone(),
        }],
        detached_signature: false,
    };
    (crypto, cert, private_key)
}

fn smime_crypto_with_material(
    mode: OutboundCryptoMode,
    cert: CryptoKeyMaterial,
    private_key: CryptoKeyMaterial,
) -> OutboundCrypto {
    OutboundCrypto {
        protocol: CryptoProtocol::Smime,
        mode,
        signer: Some(CryptoSigner {
            public_material: Some(cert.clone()),
            private_material: private_key,
        }),
        recipients: vec![CryptoRecipient { material: cert }],
        detached_signature: false,
    }
}

include!("tests/verification.rs");
include!("tests/encryption.rs");
include!("tests/openssl.rs");
include!("tests/signing.rs");
