use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use sequoia_openpgp as sq;
use sq::parse::Parse;
use sq::parse::stream::{
    DecryptionHelper, DecryptorBuilder, DetachedVerifierBuilder, MessageLayer, MessageStructure,
    VerificationError, VerificationHelper,
};
use sq::policy::StandardPolicy;
use sq::serialize::stream::{Armorer, Encryptor, LiteralWriter, Message, Signer};
use sq::types::{HashAlgorithm, KeyFlags, SymmetricAlgorithm};
use sq::{
    crypto::SessionKey,
    packet::{PKESK, SKESK},
};

use crate::crypto::ProtectedMessage;
use crate::error::MailJniError;
use crate::models::{
    CryptoDecryptionOptions, CryptoKeyFormat, CryptoKeyMaterial, CryptoPolicyStatus,
    CryptoProtocol, CryptoSignatureStatus, CryptoTrustStatus, CryptoVerificationOptions,
    MessageCryptoStatus, OutboundCrypto, OutboundCryptoMode,
};

#[derive(Debug)]
struct PgpHelperError(&'static str);

impl std::fmt::Display for PgpHelperError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for PgpHelperError {}

#[allow(clippy::needless_pass_by_value)] // Consistent with the outbound protection pipeline.
pub(crate) fn protect(
    raw: Vec<u8>,
    crypto: &OutboundCrypto,
) -> Result<ProtectedMessage, MailJniError> {
    let entity = ProtectedEntity::from_raw(&raw);
    let protected_body = match crypto.mode {
        OutboundCryptoMode::Sign => signed_mime(&entity.protected_bytes, crypto)?,
        OutboundCryptoMode::Encrypt => encrypted_mime(&entity.protected_bytes, crypto)?,
        OutboundCryptoMode::SignAndEncrypt => {
            let signed = signed_mime(&entity.protected_bytes, crypto)?;
            encrypted_mime(&signed, crypto)?
        }
    };

    let raw = entity.wrap(&protected_body);
    Ok(ProtectedMessage {
        raw,
        status: status_for_mode(crypto.mode),
    })
}

pub(crate) fn verify_raw(
    raw: &[u8],
    verification: &CryptoVerificationOptions,
) -> MessageCryptoStatus {
    let mut status = MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Openpgp),
        signed: true,
        encrypted: false,
        signature_status: CryptoSignatureStatus::Unsupported,
        trust_status: CryptoTrustStatus::Unverified,
        policy_status: CryptoPolicyStatus::NotConfigured,
        signer_ids: Vec::new(),
        errors: Vec::new(),
    };

    let Some((signed_data, signature)) = extract_detached_signature(raw) else {
        status.errors.push(
            "OpenPGP signature verification only supports multipart/signed PGP/MIME".to_string(),
        );
        return status;
    };

    let certs = match verification
        .materials
        .iter()
        .map(parse_cert)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(certs) if !certs.is_empty() => certs,
        Ok(_) => {
            status.signature_status = CryptoSignatureStatus::UnknownKey;
            return status;
        }
        Err(error) => {
            status.signature_status = CryptoSignatureStatus::Unsupported;
            status.errors.push(error.to_string());
            return status;
        }
    };

    let policy = StandardPolicy::new();
    let helper = PgpVerificationHelper::new(certs);
    match DetachedVerifierBuilder::from_bytes(signature.as_slice())
        .and_then(|builder| builder.with_policy(&policy, None, helper))
    {
        Ok(mut verifier) => match verifier.verify_bytes(&signed_data) {
            Ok(()) => {
                let helper = verifier.into_helper();
                status.signer_ids = helper.signer_ids;
                if helper.good > 0 && helper.bad == 0 {
                    status.signature_status = CryptoSignatureStatus::Valid;
                } else if helper.unknown > 0 {
                    status.signature_status = CryptoSignatureStatus::UnknownKey;
                } else {
                    status.signature_status = CryptoSignatureStatus::Invalid;
                }
            }
            Err(error) => {
                let helper = verifier.into_helper();
                status.signer_ids = helper.signer_ids;
                status.signature_status = if helper.unknown > 0 {
                    CryptoSignatureStatus::UnknownKey
                } else {
                    CryptoSignatureStatus::Invalid
                };
                status.errors.push(error.to_string());
            }
        },
        Err(error) => {
            status.signature_status = CryptoSignatureStatus::Invalid;
            status.errors.push(error.to_string());
        }
    }
    status
}

pub(crate) fn decrypt_raw(
    raw: &[u8],
    options: &CryptoDecryptionOptions,
) -> Result<crate::crypto::DecryptedMessage, MailJniError> {
    let encrypted = extract_encrypted_message(raw).ok_or_else(|| {
        MailJniError::Crypto(
            "OpenPGP decryption only supports PGP/MIME encrypted messages".to_string(),
        )
    })?;
    let certs = options
        .materials
        .iter()
        .map(|material| parse_cert(material).map(|cert| (cert, material.passphrase.clone())))
        .collect::<Result<Vec<_>, _>>()?;
    let helper = PgpDecryptionHelper::new(certs);
    let policy = StandardPolicy::new();
    let mut decryptor = DecryptorBuilder::from_bytes(encrypted.as_slice())
        .and_then(|builder| builder.with_policy(&policy, None, helper))
        .map_err(map_crypto_error)?;
    let decrypted = read_bounded(
        &mut decryptor,
        MAX_DECRYPTED_MESSAGE_BYTES,
        "OpenPGP decrypted message",
    )?;
    let helper = decryptor.into_helper();
    if !helper.decrypted {
        return Err(MailJniError::Crypto(
            "OpenPGP message could not be decrypted with supplied key material".to_string(),
        ));
    }
    Ok(crate::crypto::DecryptedMessage {
        raw: decrypted,
        status: MessageCryptoStatus {
            protocol: Some(CryptoProtocol::Openpgp),
            signed: false,
            encrypted: true,
            signature_status: CryptoSignatureStatus::NotSigned,
            trust_status: CryptoTrustStatus::NotSigned,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: Vec::new(),
            errors: Vec::new(),
        },
    })
}

// Matches DEFAULT_MAX_REQUEST_BYTES/DEFAULT_MAX_RESPONSE_BYTES: larger
// plaintext could not cross the bounded JNI response envelope anyway, and the
// cap stops deflate decompression bombs from exhausting memory.
const MAX_DECRYPTED_MESSAGE_BYTES: u64 = 64 * 1024 * 1024;

fn read_bounded(
    reader: &mut impl Read,
    max_bytes: u64,
    what: &str,
) -> Result<Vec<u8>, MailJniError> {
    let mut out = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(map_crypto_error)?;
    if out.len() as u64 > max_bytes {
        return Err(MailJniError::Crypto(format!(
            "{what} exceeds the maximum supported size of {max_bytes} bytes"
        )));
    }
    Ok(out)
}

pub(crate) fn contains_encrypted_message(raw: &[u8]) -> bool {
    extract_encrypted_message(raw).is_some()
}

pub(crate) fn contains_signed_message(raw: &[u8]) -> bool {
    extract_detached_signature(raw).is_some()
}

fn status_for_mode(mode: OutboundCryptoMode) -> MessageCryptoStatus {
    MessageCryptoStatus {
        protocol: Some(CryptoProtocol::Openpgp),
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

fn signed_mime(protected_bytes: &[u8], crypto: &OutboundCrypto) -> Result<Vec<u8>, MailJniError> {
    let signature = detached_signature(protected_bytes, crypto)?;
    let boundary = boundary(&[protected_bytes, &signature]);
    let mut body = Vec::new();
    write!(body, "--{boundary}\r\n").map_err(map_crypto_error)?;
    body.extend_from_slice(protected_bytes);
    body.extend_from_slice(b"\r\n");
    write!(
        body,
        "--{boundary}\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Description: OpenPGP digital signature\r\nContent-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"
    )
    .map_err(map_crypto_error)?;
    body.extend_from_slice(&signature);
    if !signature.ends_with(b"\r\n") {
        body.extend_from_slice(b"\r\n");
    }
    write!(body, "--{boundary}--\r\n").map_err(map_crypto_error)?;
    Ok(with_content_type(&content_type_signed(&boundary), &body))
}

fn encrypted_mime(
    protected_bytes: &[u8],
    crypto: &OutboundCrypto,
) -> Result<Vec<u8>, MailJniError> {
    let encrypted = encrypt_message(protected_bytes, crypto)?;
    let boundary = boundary(&[&encrypted]);
    let mut body = Vec::new();
    write!(
        body,
        "--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--{boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n{}",
        String::from_utf8_lossy(&encrypted)
    )
    .map_err(map_crypto_error)?;
    if !encrypted.ends_with(b"\r\n") {
        body.extend_from_slice(b"\r\n");
    }
    write!(body, "--{boundary}--\r\n").map_err(map_crypto_error)?;
    Ok(with_content_type(
        &format!(
            "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n"
        ),
        &body,
    ))
}

fn content_type_signed(boundary: &str) -> String {
    format!(
        "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"{boundary}\"\r\n"
    )
}

fn with_content_type(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"MIME-Version: 1.0\r\n");
    bytes.extend_from_slice(content_type.as_bytes());
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(body);
    bytes
}

fn detached_signature(data: &[u8], crypto: &OutboundCrypto) -> Result<Vec<u8>, MailJniError> {
    let signer = crypto
        .signer
        .as_ref()
        .ok_or_else(|| MailJniError::InvalidRequest("crypto signer is required".to_string()))?;
    let policy = StandardPolicy::new();
    let cert = parse_cert(&signer.private_material)?;
    let mut keypair = None;
    let signing_keys = cert
        .keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing();
    if let Some(signing_key) = signing_keys.secret().next() {
        let mut key = signing_key.key().clone();
        if key.secret().is_encrypted() {
            let passphrase = signer
                .private_material
                .passphrase
                .as_deref()
                .ok_or_else(|| {
                    MailJniError::Crypto("OpenPGP private key requires a passphrase".to_string())
                })?;
            key.secret_mut()
                .decrypt_in_place(signing_key.key(), &passphrase.into())
                .map_err(map_crypto_error)?;
        }
        keypair = Some(key.into_keypair().map_err(map_crypto_error)?);
    }
    let keypair = keypair
        .ok_or_else(|| MailJniError::Crypto("no suitable OpenPGP signing key found".to_string()))?;

    let mut output = Vec::new();
    let message = Message::new(&mut output);
    let message = Armorer::new(message)
        .kind(sq::armor::Kind::Signature)
        .build()
        .map_err(map_crypto_error)?;
    // The multipart/signed Content-Type advertises micalg=pgp-sha256, so the
    // signature hash must be pinned to SHA-256 (RFC 3156 requires them to match).
    let mut message = Signer::new(message, keypair)
        .map_err(map_crypto_error)?
        .detached()
        .hash_algo(HashAlgorithm::SHA256)
        .map_err(map_crypto_error)?
        .build()
        .map_err(map_crypto_error)?;
    message.write_all(data).map_err(map_crypto_error)?;
    message.finalize().map_err(map_crypto_error)?;
    Ok(output)
}

fn encrypt_message(data: &[u8], crypto: &OutboundCrypto) -> Result<Vec<u8>, MailJniError> {
    let policy = StandardPolicy::new();
    let certs = crypto
        .recipients
        .iter()
        .map(|recipient| parse_cert(&recipient.material))
        .collect::<Result<Vec<_>, _>>()?;
    let mode = KeyFlags::empty().set_transport_encryption();
    let mut recipients = Vec::new();
    for cert in &certs {
        let before = recipients.len();
        for key in cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .key_flags(&mode)
        {
            recipients.push(key);
        }
        if recipients.len() == before {
            return Err(MailJniError::Crypto(format!(
                "no suitable OpenPGP encryption subkey found for {cert}"
            )));
        }
    }

    let mut output = Vec::new();
    let message = Message::new(&mut output);
    let message = Armorer::new(message).build().map_err(map_crypto_error)?;
    let message = Encryptor::for_recipients(message, recipients)
        .build()
        .map_err(map_crypto_error)?;
    let mut message = LiteralWriter::new(message)
        .build()
        .map_err(map_crypto_error)?;
    message.write_all(data).map_err(map_crypto_error)?;
    message.finalize().map_err(map_crypto_error)?;
    Ok(output)
}

pub(crate) fn parse_cert(material: &CryptoKeyMaterial) -> Result<sq::Cert, MailJniError> {
    let bytes = material_bytes(material)?;
    sq::Cert::from_bytes(&bytes).map_err(map_crypto_error)
}

fn material_bytes(material: &CryptoKeyMaterial) -> Result<Vec<u8>, MailJniError> {
    match material.format {
        CryptoKeyFormat::Armored | CryptoKeyFormat::Pem => Ok(material.value.as_bytes().to_vec()),
        CryptoKeyFormat::DerBase64 => base64::engine::general_purpose::STANDARD
            .decode(material.value.as_bytes())
            .map_err(|error| {
                MailJniError::InvalidRequest(format!("invalid base64 crypto material: {error}"))
            }),
    }
}

struct ProtectedEntity {
    envelope_headers: Vec<u8>,
    protected_bytes: Vec<u8>,
}

impl ProtectedEntity {
    fn from_raw(raw: &[u8]) -> Self {
        let (headers, body) = split_headers_body(raw);
        let (envelope_headers, entity_headers) = partition_headers(headers);
        let protected_bytes = if entity_headers.is_empty() {
            body.to_vec()
        } else {
            let mut bytes = entity_headers;
            bytes.extend_from_slice(b"\r\n");
            bytes.extend_from_slice(body);
            bytes
        };
        Self {
            envelope_headers,
            protected_bytes,
        }
    }

    fn wrap(self, protected_body: &[u8]) -> Vec<u8> {
        let mut raw = self.envelope_headers;
        if !raw.ends_with(b"\r\n") && !raw.is_empty() {
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(protected_body);
        raw
    }
}

fn split_headers_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(index) = find_bytes(raw, b"\r\n\r\n") {
        (&raw[..index], &raw[index + 4..])
    } else if let Some(index) = find_bytes(raw, b"\n\n") {
        (&raw[..index], &raw[index + 2..])
    } else {
        (raw, &[])
    }
}

fn partition_headers(headers: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let normalized = String::from_utf8_lossy(headers).replace("\r\n", "\n");
    let mut envelope = Vec::new();
    let mut entity = Vec::new();
    let mut current_name = String::new();
    let mut current_lines: Vec<String> = Vec::new();

    let flush =
        |name: &str, lines: &mut Vec<String>, envelope: &mut Vec<u8>, entity: &mut Vec<u8>| {
            if lines.is_empty() {
                return;
            }
            let target = if is_entity_header(name) {
                entity
            } else {
                envelope
            };
            for line in lines.drain(..) {
                target.extend_from_slice(line.as_bytes());
                target.extend_from_slice(b"\r\n");
            }
        };

    for line in normalized.split('\n') {
        if line.starts_with(' ') || line.starts_with('\t') {
            current_lines.push(line.to_string());
            continue;
        }
        flush(
            &current_name,
            &mut current_lines,
            &mut envelope,
            &mut entity,
        );
        current_name = line
            .split_once(':')
            .map(|(name, _)| name.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !line.is_empty() {
            current_lines.push(line.to_string());
        }
    }
    flush(
        &current_name,
        &mut current_lines,
        &mut envelope,
        &mut entity,
    );
    (envelope, entity)
}

fn is_entity_header(name: &str) -> bool {
    matches!(
        name,
        "mime-version"
            | "content-type"
            | "content-transfer-encoding"
            | "content-disposition"
            | "content-description"
            | "content-id"
            | "content-language"
            | "content-location"
    )
}

fn extract_detached_signature(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (headers, body) = split_headers_body(raw);
    let headers_text = String::from_utf8_lossy(headers).to_ascii_lowercase();
    if is_openpgp_signed_headers(&headers_text) {
        let boundary = boundary_from_headers(headers)?;
        let parts = multipart_parts(body, &boundary);
        if parts.len() < 2 {
            return None;
        }
        let signed_data = strip_one_trailing_crlf(parts[0]).to_vec();
        let signature = part_body(parts[1]).to_vec();
        return Some((signed_data, signature));
    }

    if headers_text.contains("content-type: multipart/")
        && let Some(boundary) = boundary_from_headers(headers)
    {
        for part in multipart_parts(body, &boundary) {
            if let Some(signature) = extract_detached_signature(part) {
                return Some(signature);
            }
        }
    }

    None
}

fn extract_encrypted_message(raw: &[u8]) -> Option<Vec<u8>> {
    let (headers, body) = split_headers_body(raw);
    let headers_text = String::from_utf8_lossy(headers).to_ascii_lowercase();
    if is_openpgp_encrypted_headers(&headers_text) {
        let boundary = boundary_from_headers(headers)?;
        let parts = multipart_parts(body, &boundary);
        if parts.len() < 2 {
            return None;
        }
        return Some(part_body(parts[1]).to_vec());
    }

    if headers_text.contains("content-type: multipart/")
        && let Some(boundary) = boundary_from_headers(headers)
    {
        for part in multipart_parts(body, &boundary) {
            if let Some(encrypted) = extract_encrypted_message(part) {
                return Some(encrypted);
            }
        }
    }

    None
}

fn is_openpgp_encrypted_headers(headers: &str) -> bool {
    headers.contains("content-type: multipart/encrypted")
        && (headers.contains("protocol=\"application/pgp-encrypted\"")
            || headers.contains("protocol=application/pgp-encrypted"))
}

fn is_openpgp_signed_headers(headers: &str) -> bool {
    headers.contains("content-type: multipart/signed")
        && (headers.contains("protocol=\"application/pgp-signature\"")
            || headers.contains("protocol=application/pgp-signature"))
}

fn boundary_from_headers(headers: &[u8]) -> Option<String> {
    let value = String::from_utf8_lossy(headers)
        .replace("\r\n ", " ")
        .replace("\r\n\t", " ")
        .replace('\n', " ");
    let lower = value.to_ascii_lowercase();
    let start = lower.find("boundary=")? + "boundary=".len();
    let rest = &value[start..];
    if let Some(rest) = rest.strip_prefix('"') {
        Some(rest.split('"').next()?.to_string())
    } else {
        Some(
            rest.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string(),
        )
    }
}

fn multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let marker = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let Some(mut cursor) = find_bytes(body, &marker).map(|index| index + marker.len()) else {
        return parts;
    };

    loop {
        if body.get(cursor..cursor + 2) == Some(b"--") {
            break;
        }
        if body.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else if body.get(cursor..cursor + 1) == Some(b"\n") {
            cursor += 1;
        }
        let Some(next) = find_bytes(&body[cursor..], &marker).map(|index| cursor + index) else {
            break;
        };
        parts.push(&body[cursor..next]);
        cursor = next + marker.len();
    }
    parts
}

fn part_body(part: &[u8]) -> &[u8] {
    let (_, body) = split_headers_body(part);
    strip_one_trailing_crlf(body)
}

fn strip_one_trailing_crlf(bytes: &[u8]) -> &[u8] {
    if bytes.ends_with(b"\r\n") {
        &bytes[..bytes.len() - 2]
    } else if bytes.ends_with(b"\n") {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    }
}

fn boundary(embedded: &[&[u8]]) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    // The boundary must not occur in the content it delimits, or the
    // resulting MIME structure is corrupted (RFC 2046 section 5.1.1).
    let mut counter = 0_u64;
    loop {
        let candidate = format!("mail-jni-openpgp-{nanos}-{counter}");
        if embedded
            .iter()
            .all(|bytes| find_bytes(bytes, candidate.as_bytes()).is_none())
        {
            return candidate;
        }
        counter = counter
            .checked_add(1)
            .expect("some boundary candidate is collision-free");
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn map_crypto_error(error: impl std::fmt::Display) -> MailJniError {
    MailJniError::Crypto(error.to_string())
}

struct PgpVerificationHelper {
    certs: Vec<sq::Cert>,
    good: usize,
    unknown: usize,
    bad: usize,
    signer_ids: Vec<String>,
}

impl PgpVerificationHelper {
    fn new(certs: Vec<sq::Cert>) -> Self {
        Self {
            certs,
            good: 0,
            unknown: 0,
            bad: 0,
            signer_ids: Vec::new(),
        }
    }
}

impl VerificationHelper for PgpVerificationHelper {
    fn get_certs(&mut self, ids: &[sq::KeyHandle]) -> sq::Result<Vec<sq::Cert>> {
        self.signer_ids = openpgp_signer_ids(ids, &self.certs);
        Ok(self.certs.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> sq::Result<()> {
        for layer in structure.iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    match result {
                        Ok(_) => self.good += 1,
                        Err(
                            VerificationError::MissingKey { .. }
                            | VerificationError::UnboundKey { .. },
                        ) => self.unknown += 1,
                        Err(_) => self.bad += 1,
                    }
                }
            }
        }
        if self.good > 0 && self.bad == 0 {
            Ok(())
        } else if self.unknown > 0 {
            Err(PgpHelperError("OpenPGP signature verification failed: unknown key").into())
        } else {
            Err(PgpHelperError("OpenPGP signature verification failed").into())
        }
    }
}

fn openpgp_signer_ids(ids: &[sq::KeyHandle], certs: &[sq::Cert]) -> Vec<String> {
    let mut signer_ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
    for id in ids {
        for cert in certs {
            if cert.keys().any(|key| key.key().fingerprint().aliases(id)) {
                push_unique(&mut signer_ids, cert.fingerprint().to_string());
            }
        }
    }
    signer_ids
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&value))
    {
        values.push(value);
    }
}

struct PgpDecryptionHelper {
    certs: Vec<(sq::Cert, Option<String>)>,
    decrypted: bool,
}

impl PgpDecryptionHelper {
    fn new(certs: Vec<(sq::Cert, Option<String>)>) -> Self {
        Self {
            certs,
            decrypted: false,
        }
    }
}

impl VerificationHelper for PgpDecryptionHelper {
    fn get_certs(&mut self, _ids: &[sq::KeyHandle]) -> sq::Result<Vec<sq::Cert>> {
        Ok(Vec::new())
    }

    fn check(&mut self, _structure: MessageStructure) -> sq::Result<()> {
        Ok(())
    }
}

impl DecryptionHelper for PgpDecryptionHelper {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> sq::Result<Option<sq::Cert>> {
        let policy = StandardPolicy::new();
        for pkesk in pkesks {
            for (cert, passphrase) in &self.certs {
                for key_amalgamation in cert
                    .keys()
                    .with_policy(&policy, None)
                    .supported()
                    .alive()
                    .revoked(false)
                    .for_transport_encryption()
                    .secret()
                {
                    let mut key = key_amalgamation.key().clone();
                    if key.secret().is_encrypted() {
                        let Some(passphrase) = passphrase.as_deref() else {
                            continue;
                        };
                        if key
                            .secret_mut()
                            .decrypt_in_place(key_amalgamation.key(), &passphrase.into())
                            .is_err()
                        {
                            continue;
                        }
                    }
                    let Ok(mut keypair) = key.into_keypair() else {
                        continue;
                    };
                    if pkesk
                        .decrypt(&mut keypair, sym_algo)
                        .is_some_and(|(algo, session_key)| decrypt(algo, &session_key))
                    {
                        self.decrypted = true;
                        return Ok(Some(cert.clone()));
                    }
                }
            }
        }
        Err(
            PgpHelperError("OpenPGP message could not be decrypted with supplied key material")
                .into(),
        )
    }
}

#[cfg(test)]
mod tests;
