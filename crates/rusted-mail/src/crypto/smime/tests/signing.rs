// S/MIME: signing.

#[test]
fn signs_then_encrypts_smime_message() {
    let (crypto, _, _) = smime_crypto(OutboundCryptoMode::SignAndEncrypt);
    let protected = protect(raw_message(), &crypto).expect("sign and encrypt S/MIME message");
    let text = String::from_utf8(protected.raw).expect("encrypted message is utf8");

    assert!(text.contains("Subject: S/MIME"));
    assert!(text.contains("application/pkcs7-mime"));
    assert!(protected.status.signed);
    assert!(protected.status.encrypted);
}

#[test]
fn signs_smime_with_encrypted_private_key_material() {
    let (cert, encrypted_key) = encrypted_rsa_material("secret");
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert.clone(), encrypted_key);
    let protected =
        protect(raw_message(), &crypto).expect("sign S/MIME with encrypted private key");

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
fn encrypted_smime_private_key_with_wrong_passphrase_fails_closed() {
    let (cert, mut encrypted_key) = encrypted_rsa_material("secret");
    encrypted_key.passphrase = Some("wrong".to_string());
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert, encrypted_key);

    let error = match protect(raw_message(), &crypto) {
        Ok(_) => panic!("encrypted key unexpectedly accepted with wrong passphrase"),
        Err(error) => error,
    };

    assert!(matches!(error, MailJniError::Crypto(_)));
}

#[test]
fn encrypted_smime_private_key_without_passphrase_is_invalid_request() {
    let (cert, mut encrypted_key) = encrypted_rsa_material("secret");
    encrypted_key.passphrase = None;
    let crypto = smime_crypto_with_material(OutboundCryptoMode::Sign, cert, encrypted_key);

    let error = match protect(raw_message(), &crypto) {
        Ok(_) => panic!("encrypted key unexpectedly accepted without passphrase"),
        Err(error) => error,
    };

    assert!(matches!(error, MailJniError::InvalidRequest(_)));
}

struct RcgenRsaSigningKey {
    private_key: rsa::RsaPrivateKey,
    public_key_der: Vec<u8>,
}

impl RcgenRsaSigningKey {
    fn generate() -> Self {
        use rsa::pkcs1::EncodeRsaPublicKey;

        let mut rng = TestRng;
        let private_key =
            rsa::RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA private key");
        let public_key = rsa::RsaPublicKey::from(&private_key);
        let public_key_der = public_key
            .to_pkcs1_der()
            .expect("encode public key")
            .as_bytes()
            .to_vec();
        Self {
            private_key,
            public_key_der,
        }
    }
}

impl rcgen::PublicKeyData for RcgenRsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key_der
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

impl rcgen::SigningKey for RcgenRsaSigningKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(self.private_key.clone());
        Ok(signing_key.sign(msg).to_vec())
    }
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is utf8"));
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

struct TestRng;

impl rsa::rand_core::TryRng for TestRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).expect("OS randomness");
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for TestRng {}

