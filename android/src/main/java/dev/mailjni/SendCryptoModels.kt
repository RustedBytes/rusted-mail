package dev.mailjni

data class SendRequest(
    val from: String? = null,
    val to: List<String>,
    val cc: List<String> = emptyList(),
    val bcc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val subject: String,
    val text: String? = null,
    val html: String? = null,
    val messageId: String? = null,
    val inReplyTo: String? = null,
    val references: List<String> = emptyList(),
    val priority: MessagePriority? = null,
    val headers: List<HeaderEntry> = emptyList(),
    val attachments: List<SendAttachment> = emptyList(),
    val crypto: OutboundCrypto? = null
)

data class ReplyRequest(
    val originalMessageId: String,
    val originalReferences: List<String> = emptyList(),
    val from: String? = null,
    val to: List<String>,
    val cc: List<String> = emptyList(),
    val bcc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val subject: String,
    val text: String? = null,
    val html: String? = null,
    val messageId: String? = null,
    val priority: MessagePriority? = null,
    val headers: List<HeaderEntry> = emptyList(),
    val attachments: List<SendAttachment> = emptyList(),
    val crypto: OutboundCrypto? = null
)

data class ForwardRequest(
    val originalSubject: String,
    val from: String? = null,
    val to: List<String>,
    val cc: List<String> = emptyList(),
    val bcc: List<String> = emptyList(),
    val replyTo: List<String> = emptyList(),
    val text: String? = null,
    val html: String? = null,
    val messageId: String? = null,
    val priority: MessagePriority? = null,
    val headers: List<HeaderEntry> = emptyList(),
    val attachments: List<SendAttachment> = emptyList(),
    val crypto: OutboundCrypto? = null
)

data class OutboundCrypto(
    val protocol: CryptoProtocol,
    val mode: OutboundCryptoMode,
    val signer: CryptoSigner? = null,
    val recipients: List<CryptoRecipient> = emptyList(),
    val detachedSignature: Boolean = false
)

enum class CryptoProtocol {
    SMIME,
    OPENPGP
}

enum class OutboundCryptoMode {
    SIGN,
    ENCRYPT,
    SIGN_AND_ENCRYPT
}

data class CryptoKeyMaterial(
    val format: CryptoKeyFormat,
    val value: String,
    val passphrase: String? = null
)

enum class CryptoKeyFormat {
    PEM,
    DER_BASE64,
    ARMORED
}

data class CryptoRecipient(
    val material: CryptoKeyMaterial
)

data class CryptoSigner(
    val publicMaterial: CryptoKeyMaterial? = null,
    val privateMaterial: CryptoKeyMaterial
)

data class CryptoVerificationOptions(
    val materials: List<CryptoKeyMaterial> = emptyList(),
    val trustedSignerIds: List<String> = emptyList(),
    val rejectedSignerIds: List<String> = emptyList(),
    val requireSigned: Boolean = false,
    val requireValidSignature: Boolean = false,
    val requireTrustedSigner: Boolean = false
) {
    companion object {
        @JvmStatic
        @JvmOverloads
        fun secure(
            materials: List<CryptoKeyMaterial> = emptyList(),
            trustedSignerIds: List<String> = emptyList(),
            rejectedSignerIds: List<String> = emptyList()
        ): CryptoVerificationOptions = CryptoVerificationOptions(
            materials = materials,
            trustedSignerIds = trustedSignerIds,
            rejectedSignerIds = rejectedSignerIds,
            requireSigned = true,
            requireValidSignature = true,
            requireTrustedSigner = true
        )
    }
}

data class CryptoDecryptionOptions(
    val materials: List<CryptoKeyMaterial> = emptyList()
)

enum class CryptoTrustScope {
    ACCOUNT,
    CONTACT,
    DOMAIN
}

enum class CryptoTrustRecordKind {
    SIGNER,
    SMIME_TRUST_ANCHOR,
    SMIME_INTERMEDIATE
}

enum class CryptoTrustDecision {
    PENDING,
    TRUSTED,
    REJECTED,
    REVOKED
}

enum class CryptoTrustSource {
    MANUAL,
    TOFU,
    AUTOCRYPT,
    WKD,
    OS_CA,
    ENTERPRISE_CA,
    OCSP,
    CRL
}

enum class CryptoTrustDiscoveryMode {
    DISABLED,
    PENDING_ONLY
}

enum class CryptoRevocationMode {
    DISABLED,
    SOFT_FAIL,
    HARD_FAIL
}

enum class CryptoRevocationStatus {
    NOT_CHECKED,
    GOOD,
    REVOKED,
    UNKNOWN,
    NETWORK_ERROR,
    UNSUPPORTED
}

data class CryptoTrustRecord(
    val id: String,
    val accountId: String,
    val scope: CryptoTrustScope,
    val scopeValue: String,
    val protocol: CryptoProtocol? = null,
    val kind: CryptoTrustRecordKind = CryptoTrustRecordKind.SIGNER,
    val material: CryptoKeyMaterial? = null,
    val signerIds: List<String> = emptyList(),
    val issuerSerialIds: List<String> = emptyList(),
    val decision: CryptoTrustDecision,
    val source: CryptoTrustSource = CryptoTrustSource.MANUAL,
    val sourceUri: String? = null,
    val sourceHeader: String? = null,
    val confidence: Int? = null,
    val revocationStatus: CryptoRevocationStatus = CryptoRevocationStatus.NOT_CHECKED,
    val revocationCheckedAtMs: Long? = null,
    val revocationNextCheckAtMs: Long? = null,
    val revocationError: String? = null,
    val validFromMs: Long? = null,
    val validUntilMs: Long? = null,
    val supersedesRecordId: String? = null,
    val supersededByRecordId: String? = null,
    val createdAtMs: Long = 0,
    val updatedAtMs: Long = 0
)

data class CryptoTrustRecordListRequest(
    val accountId: String,
    val scope: CryptoTrustScope? = null,
    val scopeValue: String? = null,
    val protocol: CryptoProtocol? = null,
    val includeExpired: Boolean = false
)

data class CryptoTrustPolicy(
    val accountId: String,
    val tofu: CryptoTrustDiscoveryMode = CryptoTrustDiscoveryMode.PENDING_ONLY,
    val autocrypt: CryptoTrustDiscoveryMode = CryptoTrustDiscoveryMode.PENDING_ONLY,
    val wkd: CryptoTrustDiscoveryMode = CryptoTrustDiscoveryMode.DISABLED,
    val osCaImport: CryptoTrustDiscoveryMode = CryptoTrustDiscoveryMode.DISABLED,
    val revocation: CryptoRevocationMode = CryptoRevocationMode.SOFT_FAIL,
    val networkTimeoutMs: Long = 3000,
    val cacheTtlMs: Long = 86400000,
    val createdAtMs: Long = 0,
    val updatedAtMs: Long = 0
)

data class CryptoTrustAnchorImportRequest(
    val accountId: String,
    val scope: CryptoTrustScope? = null,
    val scopeValue: String? = null,
    val source: CryptoTrustSource = CryptoTrustSource.ENTERPRISE_CA,
    val materials: List<CryptoKeyMaterial> = emptyList()
)

data class AndroidOsCaImportRequest(
    val accountId: String,
    val scope: CryptoTrustScope = CryptoTrustScope.ACCOUNT,
    val scopeValue: String? = null,
    val includeUserInstalled: Boolean = false
)

data class AndroidOsCaImportResult(
    val records: List<CryptoTrustRecord> = emptyList(),
    val scannedAliases: List<String> = emptyList(),
    val importedAliases: List<String> = emptyList(),
    val skippedAliases: List<String> = emptyList(),
    val errors: List<String> = emptyList()
)

data class MessageCryptoStatus(
    val protocol: CryptoProtocol? = null,
    val signed: Boolean = false,
    val encrypted: Boolean = false,
    val signatureStatus: CryptoSignatureStatus = CryptoSignatureStatus.NOT_SIGNED,
    val trustStatus: CryptoTrustStatus = CryptoTrustStatus.NOT_SIGNED,
    val policyStatus: CryptoPolicyStatus = CryptoPolicyStatus.NOT_CONFIGURED,
    val signerIds: List<String> = emptyList(),
    val errors: List<String> = emptyList()
)

enum class CryptoSignatureStatus {
    NOT_SIGNED,
    VALID,
    INVALID,
    UNKNOWN_KEY,
    UNSUPPORTED
}

enum class CryptoTrustStatus {
    NOT_SIGNED,
    TRUSTED,
    UNTRUSTED,
    REJECTED,
    UNKNOWN,
    UNVERIFIED
}

enum class CryptoPolicyStatus {
    NOT_CONFIGURED,
    SATISFIED,
    FAILED
}

data class HeaderEntry(
    val name: String,
    val value: String
)

enum class MessagePriority {
    HIGH,
    NORMAL,
    LOW
}

data class SendAttachment(
    val filename: String,
    val contentType: String,
    val contentId: String? = null,
    val inline: Boolean = false,
    val base64: String? = null,
    val path: String? = null
)

data class SendResult(
    val accepted: Boolean,
    val response: String
)

data class SendAndSaveResult(
    val accepted: Boolean,
    val smtpResponse: String,
    val sentMailbox: String,
    val appended: Boolean,
    val appendResponse: String
)

data class SaveDraftResult(
    val mailbox: String,
    val appended: Boolean,
    val response: String
)
