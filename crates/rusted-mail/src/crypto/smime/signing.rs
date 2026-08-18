//! S/MIME signing, encryption, and CMS signed-attribute construction.

use super::*;

pub(super) fn sign_entity(
    protected_bytes: &[u8],
    crypto: &OutboundCrypto,
) -> Result<Vec<u8>, MailJniError> {
    let signer = crypto
        .signer
        .as_ref()
        .ok_or_else(|| MailJniError::InvalidRequest("crypto signer is required".to_string()))?;
    let key = SmimeSigningKey::from_material(
        signer
            .public_material
            .as_ref()
            .unwrap_or(&signer.private_material),
        &signer.private_material,
    )?;
    if crypto.detached_signature {
        smime_tree::sign(
            protected_bytes,
            &[&key as &dyn SigningKey],
            SystemTime::now(),
        )
        .map_err(map_smime_error)
    } else {
        opaque_signed_entity(protected_bytes, &key, SystemTime::now()).map_err(map_smime_error)
    }
}

pub(super) fn encrypt_entity(
    protected_bytes: &[u8],
    crypto: &OutboundCrypto,
) -> Result<Vec<u8>, MailJniError> {
    let recipients = crypto
        .recipients
        .iter()
        .map(|recipient| parse_certificate(&recipient.material))
        .collect::<Result<Vec<_>, _>>()?;
    smime_tree::encrypt(protected_bytes, &recipients).map_err(map_smime_error)
}

pub(super) fn opaque_signed_entity(
    protected_bytes: &[u8],
    key: &dyn SigningKey,
    now: SystemTime,
) -> Result<Vec<u8>, SmimeError> {
    let signature_der = signed_data_der(protected_bytes, key, now, true)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(signature_der);
    let wrapped = wrap_base64(&encoded, 76);
    let mut out = Vec::new();
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(
        b"Content-Type: application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"\r\n",
    );
    out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n");
    out.extend_from_slice(b"Content-Disposition: attachment; filename=\"smime.p7m\"\r\n");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(wrapped.as_bytes());
    Ok(out)
}

pub(super) fn signed_data_der(
    protected_bytes: &[u8],
    key: &dyn SigningKey,
    now: SystemTime,
    include_content: bool,
) -> Result<Vec<u8>, SmimeError> {
    let cert = key.certificate();
    let digest_alg = key
        .preferred_digest_algorithm()
        .unwrap_or(DigestAlgorithm::Sha256);
    let content_digest = digest_content(protected_bytes, &digest_alg)?;
    let signed_attrs = signed_attributes(&content_digest, now)?;
    let attrs_der = signed_attrs.to_der()?;
    let raw_sig = key.sign(&attrs_der, &digest_alg)?;
    let sid = SignerIdentifier::from(cert);
    let signer_info_version = match &sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => CmsVersion::V1,
        SignerIdentifier::SubjectKeyIdentifier(_) => CmsVersion::V3,
    };
    let signature_algorithm = signature_algorithm_for_cert(cert, &digest_alg)?;
    let digest_algorithm = AlgorithmIdentifierOwned {
        oid: digest_algorithm_oid(&digest_alg)?,
        parameters: None,
    };
    let signer_info = SignerInfo {
        version: signer_info_version,
        sid,
        digest_alg: digest_algorithm.clone(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm,
        signature: SignatureValue::new(raw_sig)?,
        unsigned_attrs: None,
    };
    let mut signer_infos: SignerInfos = SignerInfos(SetOfVec::new());
    signer_infos.0.insert(signer_info)?;
    let mut digest_algorithms: DigestAlgorithmIdentifiers = SetOfVec::new();
    digest_algorithms.insert(digest_algorithm)?;
    let mut certificates: CertificateSet = CertificateSet(SetOfVec::new());
    certificates
        .0
        .insert(CertificateChoices::Certificate(cert.clone()))?;
    let econtent = if include_content {
        let content = OctetStringRef::new(protected_bytes)?;
        Some(Any::from(AnyRef::from(content)))
    } else {
        None
    };
    let signed_data = SignedData {
        version: signer_info_version,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent,
        },
        certificates: Some(certificates),
        crls: None,
        signer_infos,
    };
    let signed_data_der = signed_data.to_der()?;
    let content_ref = AnyRef::try_from(signed_data_der.as_slice())?;
    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::from(content_ref),
    };
    content_info.to_der().map_err(Into::into)
}

pub(super) fn signed_attributes(
    content_digest: &[u8],
    now: SystemTime,
) -> Result<SignedAttributes, SmimeError> {
    let mut values: SetOfVec<Attribute> = SetOfVec::new();
    values.insert(content_type_attribute(ID_DATA)?)?;
    values.insert(message_digest_attribute(content_digest)?)?;
    values.insert(signing_time_attribute(now)?)?;
    Ok(values)
}

pub(super) fn digest_content(
    content: &[u8],
    algorithm: &DigestAlgorithm,
) -> Result<Vec<u8>, SmimeError> {
    match algorithm {
        DigestAlgorithm::Sha256 => Ok(Sha256::digest(content).to_vec()),
        DigestAlgorithm::Sha384 => Ok(Sha384::digest(content).to_vec()),
        other => Err(SmimeError::UnsupportedAlgorithm(format!(
            "S/MIME signing digest {other:?} is not supported in this build"
        ))),
    }
}

pub(super) fn digest_algorithm_oid(
    algorithm: &DigestAlgorithm,
) -> Result<ObjectIdentifier, SmimeError> {
    match algorithm {
        DigestAlgorithm::Sha256 => Ok(ID_SHA_256),
        DigestAlgorithm::Sha384 => Ok(ID_SHA_384),
        other => Err(SmimeError::UnsupportedAlgorithm(format!(
            "S/MIME signing digest {other:?} is not supported in this build"
        ))),
    }
}

pub(super) fn signature_algorithm_for_cert(
    cert: &Certificate,
    digest_algorithm: &DigestAlgorithm,
) -> Result<AlgorithmIdentifierOwned, SmimeError> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    if spki.algorithm.oid == RSA_ENCRYPTION {
        return match digest_algorithm {
            DigestAlgorithm::Sha256 => Ok(AlgorithmIdentifierOwned {
                oid: SHA_256_WITH_RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            }),
            other => Err(SmimeError::UnsupportedAlgorithm(format!(
                "RSA S/MIME signer only supports SHA-256 in this build, got {other:?}"
            ))),
        };
    }
    if spki.algorithm.oid == ID_EC_PUBLIC_KEY {
        return match digest_algorithm {
            DigestAlgorithm::Sha256 => Ok(AlgorithmIdentifierOwned {
                oid: ECDSA_WITH_SHA_256,
                parameters: None,
            }),
            DigestAlgorithm::Sha384 => Ok(AlgorithmIdentifierOwned {
                oid: ECDSA_WITH_SHA_384,
                parameters: None,
            }),
            other => Err(SmimeError::UnsupportedAlgorithm(format!(
                "EC S/MIME signer does not support digest {other:?}"
            ))),
        };
    }
    Err(SmimeError::UnsupportedAlgorithm(format!(
        "S/MIME signing certificate key algorithm {} is not supported",
        spki.algorithm.oid
    )))
}

pub(super) fn content_type_attribute(
    content_type: ObjectIdentifier,
) -> Result<Attribute, SmimeError> {
    let value = AttributeValue::new(Tag::ObjectIdentifier, content_type.as_bytes())?;
    let mut values: SetOfVec<AttributeValue> = SetOfVec::new();
    values.insert(value)?;
    Ok(Attribute {
        oid: ID_CONTENT_TYPE,
        values,
    })
}

pub(super) fn message_digest_attribute(digest: &[u8]) -> Result<Attribute, SmimeError> {
    let octets = OctetStringRef::new(digest)?;
    let value = AttributeValue::new(Tag::OctetString, octets.as_bytes())?;
    let mut values: SetOfVec<AttributeValue> = SetOfVec::new();
    values.insert(value)?;
    Ok(Attribute {
        oid: ID_MESSAGE_DIGEST,
        values,
    })
}

pub(super) fn signing_time_attribute(now: SystemTime) -> Result<Attribute, SmimeError> {
    let time = x509_cert::time::Time::try_from(now).map_err(|error| {
        SmimeError::MalformedInput(format!("signing time out of range: {error}"))
    })?;
    let time_der = time.to_der()?;
    let value = AttributeValue::from_der(&time_der)?;
    let mut values: SetOfVec<AttributeValue> = SetOfVec::new();
    values.insert(value)?;
    Ok(Attribute {
        oid: ID_SIGNING_TIME,
        values,
    })
}
