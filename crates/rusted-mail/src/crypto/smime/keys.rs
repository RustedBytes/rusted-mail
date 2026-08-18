//! Private-key parsing, signing/decryption adapters, and ECDH key agreement.

use super::*;

#[derive(Clone)]
pub(super) enum SmimePrivateKey {
    Rsa(rsa::RsaPrivateKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

pub(super) struct SmimeSigningKey {
    private_key: SmimePrivateKey,
    cert: Certificate,
}

impl SmimeSigningKey {
    pub(super) fn from_material(
        public_material: &CryptoKeyMaterial,
        private_material: &CryptoKeyMaterial,
    ) -> Result<Self, MailJniError> {
        let cert = parse_certificate(public_material)?;
        let key_der = material_bytes(private_material)?;
        let private_key = parse_private_key(&key_der, private_material.passphrase.as_deref())?;
        validate_private_key_matches_certificate(&private_key, &cert)?;
        Ok(Self { private_key, cert })
    }
}

impl SigningKey for SmimeSigningKey {
    fn sign(&self, data: &[u8], algorithm: &DigestAlgorithm) -> Result<Vec<u8>, SmimeError> {
        match (&self.private_key, algorithm) {
            (SmimePrivateKey::Rsa(key), DigestAlgorithm::Sha256) => {
                let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
                Ok(signing_key.sign(data).to_vec())
            }
            (SmimePrivateKey::P256(secret_key), DigestAlgorithm::Sha256) => {
                let signing_key = p256::ecdsa::SigningKey::from(secret_key.clone());
                let prehash = Sha256::digest(data);
                let signature: p256::ecdsa::DerSignature = signing_key
                    .sign_prehash(prehash.as_slice())
                    .map_err(|error| SmimeError::Other(format!("P-256 S/MIME sign: {error}")))?;
                Ok(signature.as_bytes().to_vec())
            }
            (SmimePrivateKey::P384(secret_key), DigestAlgorithm::Sha384) => {
                let signing_key = p384::ecdsa::SigningKey::from(secret_key.clone());
                let prehash = Sha384::digest(data);
                let signature: p384::ecdsa::DerSignature = signing_key
                    .sign_prehash(prehash.as_slice())
                    .map_err(|error| SmimeError::Other(format!("P-384 S/MIME sign: {error}")))?;
                Ok(signature.as_bytes().to_vec())
            }
            (SmimePrivateKey::Rsa(_), other) => Err(SmimeError::UnsupportedAlgorithm(format!(
                "RSA S/MIME signer only supports SHA-256 in this build, got {other:?}"
            ))),
            (SmimePrivateKey::P256(_), other) => Err(SmimeError::UnsupportedAlgorithm(format!(
                "P-256 S/MIME signer only supports SHA-256, got {other:?}"
            ))),
            (SmimePrivateKey::P384(_), other) => Err(SmimeError::UnsupportedAlgorithm(format!(
                "P-384 S/MIME signer only supports SHA-384, got {other:?}"
            ))),
        }
    }

    fn certificate(&self) -> &Certificate {
        &self.cert
    }

    fn preferred_digest_algorithm(&self) -> Option<DigestAlgorithm> {
        match &self.private_key {
            SmimePrivateKey::Rsa(_) | SmimePrivateKey::P256(_) => Some(DigestAlgorithm::Sha256),
            SmimePrivateKey::P384(_) => Some(DigestAlgorithm::Sha384),
        }
    }
}

pub(super) struct SmimeDecryptionKey {
    private_key: SmimePrivateKey,
    cert: Option<Certificate>,
}

impl DecryptionKey for SmimeDecryptionKey {
    fn decrypt_cek(
        &self,
        encrypted_key: &[u8],
        algorithm: &KeyEncryptionAlgorithm,
    ) -> Result<Vec<u8>, SmimeError> {
        match (&self.private_key, algorithm) {
            (SmimePrivateKey::Rsa(key), KeyEncryptionAlgorithm::RsaPkcs1v15) => key
                .decrypt(rsa::Pkcs1v15Encrypt, encrypted_key)
                .map_err(|_| SmimeError::DecryptionFailed("content decryption failed".into())),
            (SmimePrivateKey::Rsa(_), KeyEncryptionAlgorithm::RsaOaep) => {
                Err(SmimeError::UnsupportedAlgorithm(
                    "S/MIME RSA-OAEP key transport is not supported by this build".into(),
                ))
            }
            (SmimePrivateKey::P256(_) | SmimePrivateKey::P384(_), _) => {
                Err(SmimeError::UnsupportedAlgorithm(
                    "S/MIME EC private keys require KeyAgreeRecipientInfo".into(),
                ))
            }
            (_, other) => Err(SmimeError::UnsupportedAlgorithm(format!(
                "S/MIME key transport {other:?} is not supported by this key"
            ))),
        }
    }

    fn matches_recipient(&self, id: &SmimeRecipientIdentifier) -> bool {
        let Some(cert) = &self.cert else {
            return true;
        };
        match id {
            SmimeRecipientIdentifier::IssuerAndSerialNumber { issuer_der, serial } => cert
                .tbs_certificate()
                .issuer()
                .to_der()
                .is_ok_and(|cert_issuer| {
                    cert_issuer == *issuer_der
                        && cert.tbs_certificate().serial_number().as_bytes() == serial
                }),
            SmimeRecipientIdentifier::SubjectKeyIdentifier(identifier) => cert
                .tbs_certificate()
                .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .is_some_and(|(_critical, subject_key_id)| {
                    subject_key_id.0.as_bytes() == identifier.as_slice()
                }),
            _ => false,
        }
    }

    fn supported_key_enc_algorithm(&self) -> Option<KeyEncryptionAlgorithm> {
        match &self.private_key {
            SmimePrivateKey::Rsa(_) => Some(KeyEncryptionAlgorithm::RsaPkcs1v15),
            SmimePrivateKey::P256(_) => Some(KeyEncryptionAlgorithm::EcdhEs {
                curve: smime_tree::EcCurve::P256,
            }),
            SmimePrivateKey::P384(_) => Some(KeyEncryptionAlgorithm::EcdhEs {
                curve: smime_tree::EcCurve::P384,
            }),
        }
    }

    fn agree_ecdh(
        &self,
        ephemeral_public_key_bytes: &[u8],
        ukm: Option<&[u8]>,
        enc_cek: &[u8],
        alg: &KariAlgorithm,
    ) -> Result<Vec<u8>, SmimeError> {
        match &self.private_key {
            SmimePrivateKey::P256(secret_key) => {
                agree_ecdh_p256(secret_key, ephemeral_public_key_bytes, ukm, enc_cek, alg)
            }
            SmimePrivateKey::P384(secret_key) => {
                agree_ecdh_p384(secret_key, ephemeral_public_key_bytes, ukm, enc_cek, alg)
            }
            SmimePrivateKey::Rsa(_) => Err(SmimeError::UnsupportedAlgorithm(
                "RSA S/MIME private keys do not support EC key agreement".into(),
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(clippy::struct_field_names)] // Names are prescribed by RFC 5753 ASN.1.
pub(super) struct EccCmsSharedInfo {
    key_info: AlgorithmIdentifierOwned,
    #[asn1(
        context_specific = "0",
        tag_mode = "EXPLICIT",
        constructed = "true",
        optional = "true"
    )]
    entity_u_info: Option<OctetString>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", constructed = "true")]
    supp_pub_info: OctetString,
}

pub(super) fn agree_ecdh_p256(
    secret_key: &p256::SecretKey,
    ephemeral_public_key_bytes: &[u8],
    ukm: Option<&[u8]>,
    enc_cek: &[u8],
    alg: &KariAlgorithm,
) -> Result<Vec<u8>, SmimeError> {
    match (&alg.key_agreement, &alg.key_wrap) {
        (KariKeyAgreement::StdDhSha256Kdf, KeyWrapAlgorithm::Aes128Kw) => {
            let public_key =
                p256::PublicKey::from_sec1_bytes(ephemeral_public_key_bytes).map_err(|error| {
                    SmimeError::MalformedInput(format!("P-256 originator public key: {error}"))
                })?;
            let shared_secret = secret_key.diffie_hellman(&public_key);
            derive_kek_and_unwrap::<Sha256>(
                shared_secret.raw_secret_bytes().as_slice(),
                ID_AES_128_WRAP,
                128,
                ukm,
                enc_cek,
            )
        }
        _ => Err(SmimeError::UnsupportedAlgorithm(format!(
            "P-256 S/MIME KARI algorithm {alg:?} is not supported"
        ))),
    }
}

pub(super) fn agree_ecdh_p384(
    secret_key: &p384::SecretKey,
    ephemeral_public_key_bytes: &[u8],
    ukm: Option<&[u8]>,
    enc_cek: &[u8],
    alg: &KariAlgorithm,
) -> Result<Vec<u8>, SmimeError> {
    match (&alg.key_agreement, &alg.key_wrap) {
        (KariKeyAgreement::StdDhSha384Kdf, KeyWrapAlgorithm::Aes256Kw) => {
            let public_key =
                p384::PublicKey::from_sec1_bytes(ephemeral_public_key_bytes).map_err(|error| {
                    SmimeError::MalformedInput(format!("P-384 originator public key: {error}"))
                })?;
            let shared_secret = secret_key.diffie_hellman(&public_key);
            derive_kek_and_unwrap::<Sha384>(
                shared_secret.raw_secret_bytes().as_slice(),
                ID_AES_256_WRAP,
                256,
                ukm,
                enc_cek,
            )
        }
        _ => Err(SmimeError::UnsupportedAlgorithm(format!(
            "P-384 S/MIME KARI algorithm {alg:?} is not supported"
        ))),
    }
}

pub(super) fn derive_kek_and_unwrap<D>(
    shared_secret: &[u8],
    wrap_oid: ObjectIdentifier,
    wrap_key_bits: u32,
    ukm: Option<&[u8]>,
    enc_cek: &[u8],
) -> Result<Vec<u8>, SmimeError>
where
    D: Digest + sha2::digest::FixedOutputReset,
{
    if enc_cek.len() <= aes_kw::IV_LEN || !enc_cek.len().is_multiple_of(8) {
        return Err(SmimeError::MalformedInput(
            "AES-KW encrypted CEK length is invalid".into(),
        ));
    }
    let shared_info = EccCmsSharedInfo {
        key_info: AlgorithmIdentifierOwned {
            oid: wrap_oid,
            parameters: None,
        },
        entity_u_info: ukm.map(OctetString::new).transpose()?,
        supp_pub_info: OctetString::new(wrap_key_bits.to_be_bytes())?,
    };
    let shared_info_der = shared_info.to_der()?;
    let mut kek = vec![0u8; (wrap_key_bits / 8) as usize];
    ansi_x963_kdf::derive_key_into::<D>(shared_secret, &shared_info_der, &mut kek)
        .map_err(|error| SmimeError::Other(format!("ANSI X9.63 KDF failed: {error}")))?;
    let mut cek = vec![0u8; enc_cek.len() - aes_kw::IV_LEN];

    match wrap_key_bits {
        128 => {
            use aes_kw::KeyInit;
            let kek: &[u8; 16] = kek.as_slice().try_into().map_err(|_| {
                SmimeError::MalformedInput("AES-128-KW KEK must be 16 bytes".into())
            })?;
            let unwrapper = aes_kw::KwAes128::new(kek.into());
            unwrapper
                .unwrap_key(enc_cek, &mut cek)
                .map_err(|_| SmimeError::DecryptionFailed("content decryption failed".into()))?;
        }
        256 => {
            use aes_kw::KeyInit;
            let kek: &[u8; 32] = kek.as_slice().try_into().map_err(|_| {
                SmimeError::MalformedInput("AES-256-KW KEK must be 32 bytes".into())
            })?;
            let unwrapper = aes_kw::KwAes256::new(kek.into());
            unwrapper
                .unwrap_key(enc_cek, &mut cek)
                .map_err(|_| SmimeError::DecryptionFailed("content decryption failed".into()))?;
        }
        _ => {
            return Err(SmimeError::UnsupportedAlgorithm(format!(
                "AES-KW key size {wrap_key_bits} is not supported"
            )));
        }
    }

    Ok(cek)
}

pub(super) fn decryption_keys_from_materials(
    materials: &[CryptoKeyMaterial],
) -> Result<Vec<SmimeDecryptionKey>, MailJniError> {
    let mut certs = Vec::with_capacity(materials.len());
    let mut private_keys = Vec::with_capacity(materials.len());
    let mut invalid_material_errors = Vec::with_capacity(materials.len());

    for material in materials {
        let bytes = match material_bytes(material) {
            Ok(bytes) => bytes,
            Err(error) => {
                invalid_material_errors.push(error.to_string());
                continue;
            }
        };
        let parsed_cert = Certificate::from_der(&bytes).ok();
        let is_cert = parsed_cert.is_some();
        let parsed_key = parse_private_key(&bytes, material.passphrase.as_deref());
        if let Some(cert) = parsed_cert {
            certs.push(cert);
        }
        match parsed_key {
            Ok(private_key) => private_keys.push(private_key),
            Err(MailJniError::InvalidRequest(message)) => {
                return Err(MailJniError::InvalidRequest(message));
            }
            Err(error) if !is_cert => {
                invalid_material_errors.push(error.to_string());
            }
            Err(_) => {}
        }
    }

    if private_keys.is_empty() {
        return Err(MailJniError::InvalidRequest(
            if invalid_material_errors.is_empty() {
                "S/MIME decryption requires private key material".to_string()
            } else {
                format!(
                    "S/MIME decryption requires private key material; parse errors: {}",
                    invalid_material_errors.join("; ")
                )
            },
        ));
    }

    Ok(private_keys
        .into_iter()
        .map(|private_key| {
            let cert = certs
                .iter()
                .find(|cert| validate_private_key_matches_certificate(&private_key, cert).is_ok())
                .cloned();
            SmimeDecryptionKey { private_key, cert }
        })
        .collect())
}

pub(super) fn parse_private_key(
    key_der: &[u8],
    passphrase: Option<&str>,
) -> Result<SmimePrivateKey, MailJniError> {
    if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_der(key_der)
        .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(key_der))
    {
        return Ok(SmimePrivateKey::Rsa(key));
    }
    if let Ok(secret_key) = p256::SecretKey::from_pkcs8_der(key_der) {
        return Ok(SmimePrivateKey::P256(secret_key));
    }
    if let Ok(secret_key) = p384::SecretKey::from_pkcs8_der(key_der) {
        return Ok(SmimePrivateKey::P384(secret_key));
    }
    if let Some(passphrase) = passphrase {
        if let Ok(key) =
            rsa::RsaPrivateKey::from_pkcs8_encrypted_der(key_der, passphrase.as_bytes())
        {
            return Ok(SmimePrivateKey::Rsa(key));
        }
        if let Ok(secret_key) =
            p256::SecretKey::from_pkcs8_encrypted_der(key_der, passphrase.as_bytes())
        {
            return Ok(SmimePrivateKey::P256(secret_key));
        }
        if let Ok(secret_key) =
            p384::SecretKey::from_pkcs8_encrypted_der(key_der, passphrase.as_bytes())
        {
            return Ok(SmimePrivateKey::P384(secret_key));
        }
    } else if rsa::pkcs8::EncryptedPrivateKeyInfoRef::try_from(key_der).is_ok() {
        return Err(MailJniError::InvalidRequest(
            "encrypted S/MIME private key requires passphrase".to_string(),
        ));
    }
    Err(MailJniError::Crypto(
        "failed to parse S/MIME private key as RSA PKCS#8/PKCS#1, P-256 PKCS#8, or P-384 PKCS#8 DER".to_string(),
    ))
}

pub(super) fn validate_private_key_matches_certificate(
    private_key: &SmimePrivateKey,
    cert: &Certificate,
) -> Result<(), MailJniError> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let matches = match private_key {
        SmimePrivateKey::Rsa(key) => {
            spki.algorithm.oid == RSA_ENCRYPTION
                && spki
                    .to_der()
                    .ok()
                    .and_then(|der| rsa::RsaPublicKey::from_public_key_der(&der).ok())
                    .is_some_and(|public_key| public_key == key.to_public_key())
        }
        SmimePrivateKey::P256(secret_key) => {
            spki.algorithm.oid == ID_EC_PUBLIC_KEY
                && p256::PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                    .ok()
                    .is_some_and(|public_key| public_key == secret_key.public_key())
        }
        SmimePrivateKey::P384(secret_key) => {
            spki.algorithm.oid == ID_EC_PUBLIC_KEY
                && p384::PublicKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                    .ok()
                    .is_some_and(|public_key| public_key == secret_key.public_key())
        }
    };
    if matches {
        Ok(())
    } else {
        Err(MailJniError::Crypto(
            "S/MIME private key does not match signer certificate public key".to_string(),
        ))
    }
}

pub(super) fn status_for_mode(mode: OutboundCryptoMode) -> MessageCryptoStatus {
    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed: matches!(
            mode,
            OutboundCryptoMode::Sign | OutboundCryptoMode::SignAndEncrypt
        ),
        encrypted: matches!(
            mode,
            OutboundCryptoMode::Encrypt | OutboundCryptoMode::SignAndEncrypt
        ),
        signature_status: if matches!(
            mode,
            OutboundCryptoMode::Sign | OutboundCryptoMode::SignAndEncrypt
        ) {
            CryptoSignatureStatus::UnknownKey
        } else {
            CryptoSignatureStatus::NotSigned
        },
        trust_status: if matches!(
            mode,
            OutboundCryptoMode::Sign | OutboundCryptoMode::SignAndEncrypt
        ) {
            CryptoTrustStatus::Unverified
        } else {
            CryptoTrustStatus::NotSigned
        },
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: Vec::new(),
        errors: Vec::new(),
    }
}

pub(super) fn parse_certificate(material: &CryptoKeyMaterial) -> Result<Certificate, MailJniError> {
    let bytes = material_bytes(material)?;
    Certificate::from_der(&bytes).map_err(|error| {
        MailJniError::Crypto(format!("failed to parse S/MIME certificate: {error}"))
    })
}

pub(super) fn material_bytes(material: &CryptoKeyMaterial) -> Result<Vec<u8>, MailJniError> {
    match material.format {
        CryptoKeyFormat::DerBase64 => base64::engine::general_purpose::STANDARD
            .decode(material.value.as_bytes())
            .map_err(|error| {
                MailJniError::InvalidRequest(format!("invalid base64 crypto material: {error}"))
            }),
        CryptoKeyFormat::Pem | CryptoKeyFormat::Armored => {
            if material.value.contains("-----BEGIN ") {
                decode_pem(&material.value)
            } else {
                Ok(material.value.as_bytes().to_vec())
            }
        }
    }
}

pub(super) fn decode_pem(value: &str) -> Result<Vec<u8>, MailJniError> {
    let mut in_body = false;
    let mut b64 = String::new();
    for line in value.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if in_body && !trimmed.contains(':') && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "PEM crypto material does not contain a decodable body".to_string(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|error| {
            MailJniError::InvalidRequest(format!("invalid PEM crypto material: {error}"))
        })
}
