use std::time::SystemTime;

use base64::Engine as _;
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignatureValue,
        SignedAttributes, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
    },
};
use const_oid::db::rfc5911::{
    ID_AES_128_WRAP, ID_AES_256_WRAP, ID_CONTENT_TYPE, ID_DATA, ID_ENVELOPED_DATA,
    ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, ID_SHA_256, ID_SHA_384, ID_SHA_512,
    RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION,
    SHA_512_WITH_RSA_ENCRYPTION,
};
use der::{
    Any, AnyRef, Decode, Encode, Sequence, Tag,
    asn1::{ObjectIdentifier, OctetString, OctetStringRef, SetOfVec},
};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::hazmat::PrehashSigner;
use smime_tree::{
    DecryptionKey, DigestAlgorithm, KariAlgorithm, KariKeyAgreement, KeyEncryptionAlgorithm,
    KeyWrapAlgorithm, NoRevocationCheck, RecipientIdentifier as SmimeRecipientIdentifier,
    SignerResult, SigningKey, SmimeError, VerificationResult,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{
    Certificate,
    attr::{Attribute, AttributeValue},
};

use crate::crypto::{DecryptedMessage, ProtectedMessage, VerifiedSignature, mime_tree};
use crate::error::MailJniError;
use crate::models::{
    CryptoDecryptionOptions, CryptoKeyFormat, CryptoKeyMaterial, CryptoPolicyStatus,
    CryptoProtocol, CryptoSignatureStatus, CryptoTrustStatus, CryptoVerificationOptions,
    MessageCryptoStatus, OutboundCrypto, OutboundCryptoMode,
};

#[allow(clippy::needless_pass_by_value)] // Consistent with the outbound protection pipeline.
pub(crate) fn protect(
    raw: Vec<u8>,
    crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    let entity = ProtectedEntity::from_raw(&raw);
    let protected_body = match crypto.mode {
        OutboundCryptoMode::Sign => sign_entity(&entity.protected_bytes, crypto)?,
        OutboundCryptoMode::Encrypt => encrypt_entity(&entity.protected_bytes, crypto)?,
        OutboundCryptoMode::SignAndEncrypt => {
            let signed = sign_entity(&entity.protected_bytes, crypto)?;
            encrypt_entity(&signed, crypto)?
        }
    };

    Ok(ProtectedMessage {
        raw: entity.wrap(&protected_body),
        status: status_for_mode(crypto.mode),
    })
}

pub(crate) fn verify_raw(
    raw: &[u8],
    verification: &CryptoVerificationOptions,
) -> VerifiedSignature {
    let message = mime_tree::parse(raw);
    let Some((message, entity)) = message
        .as_ref()
        .and_then(|message| Some((message, extract_signed_entity(raw, message)?)))
    else {
        return VerifiedSignature::whole_message(smime_verification_error_status(
            CryptoSignatureStatus::Unsupported,
            "S/MIME signature verification only supports two-part multipart/signed and opaque signed-data messages".to_string(),
        ));
    };

    let mut status = match smime_verification_certificates(verification) {
        Ok(certificates) => {
            verify_signed_entity(&entity.signed_content, &entity.signature, &certificates)
        }
        Err(status) => status,
    };
    let sender_matches = status.signature_status != CryptoSignatureStatus::Valid
        || check_certificate_sender(&entity.signature, verification, message, &mut status.errors);
    VerifiedSignature {
        status,
        covers_message: entity.covers_message,
        sender_matches,
    }
}

fn verify_signed_entity(
    signed_data: &[u8],
    signature_der: &[u8],
    supplied: &[Certificate],
) -> MessageCryptoStatus {
    // Only CA certificates may vouch for other certificates. Supplied leaf
    // certificates are matched directly below (RFC 5280 section 4.2.1.9).
    let anchors: Vec<Certificate> = supplied
        .iter()
        .filter(|certificate| is_trust_anchor(certificate))
        .cloned()
        .collect();
    let status = verify_smime_signature(signed_data, signature_der, &anchors);
    if status.signature_status != CryptoSignatureStatus::Valid
        && let Some(leaf_status) =
            verify_with_supplied_signer_certificate(signed_data, signature_der, supplied)
    {
        return leaf_status;
    }

    status
}

fn base_smime_verification_status(signature_status: CryptoSignatureStatus) -> MessageCryptoStatus {
    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Smime),
        signed: true,
        encrypted: false,
        signature_status,
        trust_status: CryptoTrustStatus::Unverified,
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: Vec::new(),
        errors: Vec::new(),
    }
}

fn smime_verification_error_status(
    signature_status: CryptoSignatureStatus,
    error: String,
) -> MessageCryptoStatus {
    let mut status = base_smime_verification_status(signature_status);
    status.errors.push(error);
    status
}

fn smime_verification_certificates(
    verification: &CryptoVerificationOptions,
) -> Result<Vec<Certificate>, MessageCryptoStatus> {
    match verification
        .materials
        .iter()
        .map(parse_certificate)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(certificates) if !certificates.is_empty() => Ok(certificates),
        Ok(_) => Err(base_smime_verification_status(
            CryptoSignatureStatus::UnknownKey,
        )),
        Err(error) => Err(smime_verification_error_status(
            CryptoSignatureStatus::Unsupported,
            error.to_string(),
        )),
    }
}

fn verify_smime_signature(
    signed_data: &[u8],
    signature_der: &[u8],
    anchors: &[Certificate],
) -> MessageCryptoStatus {
    match smime_tree::verify(
        signed_data,
        signature_der,
        anchors,
        SystemTime::now(),
        &NoRevocationCheck,
    ) {
        Ok(result) if result.all_verified() => {
            match check_signer_certificate_usage(signature_der, anchors) {
                Ok(()) => verified_smime_status(signature_der, &result),
                Err(error) => {
                    smime_verification_error_status(CryptoSignatureStatus::Invalid, error)
                }
            }
        }
        Ok(result) => failed_signer_status(signature_der, &result.signers),
        Err(SmimeError::CertChain(error)) => {
            smime_verification_error_status(CryptoSignatureStatus::UnknownKey, error.to_string())
        }
        Err(SmimeError::AllSignersFailed(signers)) => failed_signer_status(signature_der, &signers),
        Err(error) => {
            smime_verification_error_status(CryptoSignatureStatus::Invalid, error.to_string())
        }
    }
}

fn verified_smime_status(signature_der: &[u8], result: &VerificationResult) -> MessageCryptoStatus {
    let mut status = base_smime_verification_status(CryptoSignatureStatus::Valid);
    status.signer_ids = smime_signer_ids(
        signature_der,
        result
            .verified_signers()
            .filter_map(|signer| signer.subject.clone())
            .collect(),
    );
    status
}

fn failed_signer_status(signature_der: &[u8], signers: &[SignerResult]) -> MessageCryptoStatus {
    // smime-tree reports an unsuitable certificate like a missing trust anchor.
    let signature_status = if check_signer_certificate_usage(signature_der, &[]).is_err() {
        CryptoSignatureStatus::Invalid
    } else {
        failed_signer_signature_status(signers)
    };
    let mut status = base_smime_verification_status(signature_status);
    status.signer_ids = smime_signer_ids(signature_der, signer_subjects(signers));
    status.errors = signers
        .iter()
        .filter_map(|signer| signer.error.clone())
        .collect();
    status
}

fn failed_signer_signature_status(signers: &[SignerResult]) -> CryptoSignatureStatus {
    if signers
        .iter()
        .any(|signer| signer.error.as_deref().is_some_and(is_unknown_key_error))
    {
        CryptoSignatureStatus::UnknownKey
    } else {
        CryptoSignatureStatus::Invalid
    }
}

fn signer_subjects(signers: &[SignerResult]) -> Vec<String> {
    signers
        .iter()
        .filter_map(|signer| signer.subject.clone())
        .collect()
}

pub(crate) fn decrypt_raw(
    raw: &[u8],
    options: &CryptoDecryptionOptions,
) -> Result<DecryptedMessage, MailJniError> {
    let enveloped_der = extract_enveloped_data(raw).ok_or_else(|| {
        MailJniError::Crypto(
            "S/MIME decryption only supports application/pkcs7-mime enveloped-data messages"
                .to_string(),
        )
    })?;
    let keys = decryption_keys_from_materials(&options.materials)?;
    let mut last_error = None;

    for key in &keys {
        match smime_tree::decrypt(&enveloped_der, key) {
            Ok(plain) => {
                let mut status = decrypted_status(&plain);
                if is_unauthenticated_encryption(&enveloped_der) {
                    status.errors.push(
                        "S/MIME enveloped-data (AES-CBC) has no integrity protection; decrypted content may have been modified, so do not load remote content".to_string(),
                    );
                }
                return Ok(DecryptedMessage { status, raw: plain });
            }
            Err(error) => last_error = Some(error),
        }
    }

    Err(MailJniError::Crypto(last_error.map_or_else(
        || "S/MIME message could not be decrypted with supplied key material".to_string(),
        |error| error.to_string(),
    )))
}

pub(crate) fn contains_enveloped_data(raw: &[u8]) -> bool {
    extract_enveloped_data(raw).is_some()
}

pub(crate) fn contains_signed_data(raw: &[u8]) -> bool {
    mime_tree::parse(raw).is_some_and(|message| extract_signed_entity(raw, &message).is_some())
}

/// The MIME entity carried by a message that is one opaque signed-data object
/// (RFC 8551 section 3.5.2), which must be unwrapped before it can be shown.
pub(crate) fn opaque_signed_content(raw: &[u8]) -> Option<Vec<u8>> {
    let message = mime_tree::parse(raw)?;
    extract_opaque_signed_data(&message)
        .filter(|entity| entity.covers_message)
        .map(|entity| entity.signed_content)
}

mod keys;
mod mime;
mod signing;
mod verification;

use keys::{SmimeSigningKey, decryption_keys_from_materials, parse_certificate, status_for_mode};
use mime::{
    ProtectedEntity, decrypted_status, extract_enveloped_data, extract_opaque_signed_data,
    extract_signed_entity, is_unauthenticated_encryption, is_unknown_key_error, map_smime_error,
    wrap_base64,
};
use signing::{encrypt_entity, sign_entity};
use verification::{
    check_certificate_sender, check_signer_certificate_usage, is_trust_anchor, smime_signer_ids,
    verify_with_supplied_signer_certificate,
};

#[cfg(test)]
use keys::material_bytes;
#[cfg(test)]
use mime::find_bytes;

#[cfg(test)]
mod tests;
