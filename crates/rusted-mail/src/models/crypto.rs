//! Message cryptography, key material, trust policy, headers, and attachments.

use super::{Deserialize, Serialize, fmt};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundCrypto {
    pub protocol: CryptoProtocol,
    pub mode: OutboundCryptoMode,
    pub signer: Option<CryptoSigner>,
    #[serde(default)]
    pub recipients: Vec<CryptoRecipient>,
    #[serde(default)]
    pub detached_signature: bool,
}

impl fmt::Debug for OutboundCrypto {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundCrypto")
            .field("protocol", &self.protocol)
            .field("mode", &self.mode)
            .field("signer", &self.signer)
            .field("recipients", &self.recipients)
            .field("detached_signature", &self.detached_signature)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoProtocol {
    Smime,
    Openpgp,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutboundCryptoMode {
    Sign,
    Encrypt,
    SignAndEncrypt,
}

#[allow(dead_code)]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoKeyMaterial {
    pub format: CryptoKeyFormat,
    pub value: String,
    pub passphrase: Option<String>,
}

impl fmt::Debug for CryptoKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CryptoKeyMaterial")
            .field("format", &self.format)
            .field("value", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoKeyFormat {
    Pem,
    DerBase64,
    Armored,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoRecipient {
    pub material: CryptoKeyMaterial,
}

impl fmt::Debug for CryptoRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CryptoRecipient")
            .field("material", &self.material)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoSigner {
    pub public_material: Option<CryptoKeyMaterial>,
    pub private_material: CryptoKeyMaterial,
}

impl fmt::Debug for CryptoSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CryptoSigner")
            .field("public_material", &self.public_material)
            .field("private_material", &self.private_material)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoVerificationOptions {
    #[serde(default)]
    pub materials: Vec<CryptoKeyMaterial>,
    #[serde(default)]
    pub trusted_signer_ids: Vec<String>,
    #[serde(default)]
    pub rejected_signer_ids: Vec<String>,
    #[serde(default)]
    pub require_signed: bool,
    #[serde(default)]
    pub require_valid_signature: bool,
    #[serde(default)]
    pub require_trusted_signer: bool,
}

impl CryptoVerificationOptions {
    #[must_use]
    pub fn requires_crypto_policy(&self) -> bool {
        self.require_signed
            || self.require_valid_signature
            || self.require_trusted_signer
            || !self.rejected_signer_ids.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoTrustScope {
    Account,
    Contact,
    Domain,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoTrustRecordKind {
    Signer,
    SmimeTrustAnchor,
    SmimeIntermediate,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoTrustDecision {
    Pending,
    Trusted,
    Rejected,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoTrustSource {
    Manual,
    Tofu,
    Autocrypt,
    Wkd,
    OsCa,
    EnterpriseCa,
    Ocsp,
    Crl,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[derive(Default)]
pub enum CryptoTrustDiscoveryMode {
    #[default]
    Disabled,
    PendingOnly,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoRevocationMode {
    Disabled,
    SoftFail,
    HardFail,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoRevocationStatus {
    NotChecked,
    Good,
    Revoked,
    Unknown,
    NetworkError,
    Unsupported,
}

fn default_crypto_trust_source() -> CryptoTrustSource {
    CryptoTrustSource::Manual
}

fn default_crypto_revocation_status() -> CryptoRevocationStatus {
    CryptoRevocationStatus::NotChecked
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustRecord {
    pub id: String,
    pub account_id: String,
    pub scope: CryptoTrustScope,
    pub scope_value: String,
    pub protocol: Option<CryptoProtocol>,
    pub kind: CryptoTrustRecordKind,
    pub material: Option<CryptoKeyMaterial>,
    #[serde(default)]
    pub signer_ids: Vec<String>,
    #[serde(default)]
    pub issuer_serial_ids: Vec<String>,
    pub decision: CryptoTrustDecision,
    #[serde(default = "default_crypto_trust_source")]
    pub source: CryptoTrustSource,
    #[serde(default)]
    pub source_uri: Option<String>,
    #[serde(default)]
    pub source_header: Option<String>,
    #[serde(default)]
    pub confidence: Option<u8>,
    #[serde(default = "default_crypto_revocation_status")]
    pub revocation_status: CryptoRevocationStatus,
    #[serde(default)]
    pub revocation_checked_at_ms: Option<u64>,
    #[serde(default)]
    pub revocation_next_check_at_ms: Option<u64>,
    #[serde(default)]
    pub revocation_error: Option<String>,
    #[serde(default)]
    pub valid_from_ms: Option<u64>,
    #[serde(default)]
    pub valid_until_ms: Option<u64>,
    #[serde(default)]
    pub supersedes_record_id: Option<String>,
    #[serde(default)]
    pub superseded_by_record_id: Option<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustRecordUpsertRequest {
    pub record: CryptoTrustRecord,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustRecordListRequest {
    pub account_id: String,
    #[serde(default)]
    pub scope: Option<CryptoTrustScope>,
    #[serde(default)]
    pub scope_value: Option<String>,
    #[serde(default)]
    pub protocol: Option<CryptoProtocol>,
    #[serde(default)]
    pub include_expired: bool,
}

fn default_crypto_trust_discovery_mode() -> CryptoTrustDiscoveryMode {
    CryptoTrustDiscoveryMode::PendingOnly
}

fn default_crypto_revocation_mode() -> CryptoRevocationMode {
    CryptoRevocationMode::SoftFail
}

fn default_trust_timeout_ms() -> u64 {
    3000
}

fn default_trust_cache_ttl_ms() -> u64 {
    86_400_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustPolicy {
    pub account_id: String,
    #[serde(default = "default_crypto_trust_discovery_mode")]
    pub tofu: CryptoTrustDiscoveryMode,
    #[serde(default = "default_crypto_trust_discovery_mode")]
    pub autocrypt: CryptoTrustDiscoveryMode,
    #[serde(default)]
    pub wkd: CryptoTrustDiscoveryMode,
    #[serde(default)]
    pub os_ca_import: CryptoTrustDiscoveryMode,
    #[serde(default = "default_crypto_revocation_mode")]
    pub revocation: CryptoRevocationMode,
    #[serde(default = "default_trust_timeout_ms")]
    pub network_timeout_ms: u64,
    #[serde(default = "default_trust_cache_ttl_ms")]
    pub cache_ttl_ms: u64,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustPolicyUpsertRequest {
    pub policy: CryptoTrustPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoTrustAnchorImportRequest {
    pub account_id: String,
    #[serde(default)]
    pub scope: Option<CryptoTrustScope>,
    #[serde(default)]
    pub scope_value: Option<String>,
    #[serde(default = "default_crypto_trust_source")]
    pub source: CryptoTrustSource,
    #[serde(default)]
    pub materials: Vec<CryptoKeyMaterial>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoDecryptionOptions {
    #[serde(default)]
    pub materials: Vec<CryptoKeyMaterial>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoSignatureStatus {
    NotSigned,
    Valid,
    Invalid,
    UnknownKey,
    Unsupported,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoTrustStatus {
    NotSigned,
    Trusted,
    Untrusted,
    Rejected,
    Unknown,
    Unverified,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoPolicyStatus {
    NotConfigured,
    Satisfied,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageCryptoStatus {
    pub protocol: Option<CryptoProtocol>,
    pub signed: bool,
    pub encrypted: bool,
    pub signature_status: CryptoSignatureStatus,
    pub trust_status: CryptoTrustStatus,
    pub policy_status: CryptoPolicyStatus,
    pub signer_ids: Vec<String>,
    pub errors: Vec<String>,
}

impl Default for MessageCryptoStatus {
    fn default() -> Self {
        Self {
            protocol: None,
            signed: false,
            encrypted: false,
            signature_status: CryptoSignatureStatus::NotSigned,
            trust_status: CryptoTrustStatus::NotSigned,
            policy_status: CryptoPolicyStatus::NotConfigured,
            signer_ids: Vec::new(),
            errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessagePriority {
    High,
    Normal,
    Low,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub content_id: Option<String>,
    #[serde(default)]
    pub inline: bool,
    pub base64: Option<String>,
    pub path: Option<String>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Attachment")
            .field("filename", &self.filename)
            .field("content_type", &self.content_type)
            .field("content_id", &self.content_id)
            .field("inline", &self.inline)
            .field("base64", &self.base64.as_ref().map(|_| "[REDACTED]"))
            .field("path", &self.path.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}
