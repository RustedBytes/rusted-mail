package dev.mailjni

import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.Certificate
import java.security.cert.X509Certificate

internal interface AndroidCertificateStore {
    fun aliases(): List<String>
    fun certificate(alias: String): Certificate?
}

internal class AndroidPlatformCertificateStore(
    private val keyStoreType: String = "AndroidCAStore"
) : AndroidCertificateStore {
    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(keyStoreType).apply { load(null) }
    }

    override fun aliases(): List<String> {
        val enumeration = keyStore.aliases()
        val aliases = mutableListOf<String>()
        while (enumeration.hasMoreElements()) {
            aliases += enumeration.nextElement()
        }
        return aliases
    }

    override fun certificate(alias: String): Certificate? = keyStore.getCertificate(alias)
}

internal data class AndroidOsCaImportPreparation(
    val importRequest: CryptoTrustAnchorImportRequest?,
    val scannedAliases: List<String>,
    val importedAliases: List<String>,
    val skippedAliases: List<String>,
    val errors: List<String>
)


internal fun prepareAndroidOsCaImport(
    request: AndroidOsCaImportRequest,
    certificateStore: AndroidCertificateStore,
    base64Encoder: (ByteArray) -> String
): AndroidOsCaImportPreparation {
    val scannedAliases = try {
        certificateStore.aliases().sorted()
    } catch (error: Throwable) {
        return AndroidOsCaImportPreparation(
            importRequest = null,
            scannedAliases = emptyList(),
            importedAliases = emptyList(),
            skippedAliases = emptyList(),
            errors = listOf("Android OS CA store unavailable: ${error.message ?: error.javaClass.simpleName}")
        )
    }
    val importedAliases = mutableListOf<String>()
    val skippedAliases = mutableListOf<String>()
    val errors = mutableListOf<String>()
    val materials = mutableListOf<CryptoKeyMaterial>()
    val seenFingerprints = mutableSetOf<String>()

    for (alias in scannedAliases) {
        if (alias.startsWith("user:") && !request.includeUserInstalled) {
            skippedAliases += alias
            continue
        }
        val certificate = try {
            certificateStore.certificate(alias)
        } catch (error: Throwable) {
            skippedAliases += alias
            errors += "$alias: failed to read certificate: ${error.message ?: error.javaClass.simpleName}"
            continue
        }
        if (certificate !is X509Certificate) {
            skippedAliases += alias
            errors += "$alias: skipped non-X509 certificate"
            continue
        }
        val der = try {
            certificate.encoded
        } catch (error: Throwable) {
            skippedAliases += alias
            errors += "$alias: failed to encode certificate: ${error.message ?: error.javaClass.simpleName}"
            continue
        }
        val fingerprint = sha256Hex(der)
        if (!seenFingerprints.add(fingerprint)) {
            skippedAliases += alias
            continue
        }
        materials += CryptoKeyMaterial(
            format = CryptoKeyFormat.DER_BASE64,
            value = base64Encoder(der)
        )
        importedAliases += alias
    }

    if (materials.isEmpty()) {
        errors += "No importable Android OS CA certificates found"
        return AndroidOsCaImportPreparation(
            importRequest = null,
            scannedAliases = scannedAliases,
            importedAliases = importedAliases,
            skippedAliases = skippedAliases,
            errors = errors
        )
    }

    return AndroidOsCaImportPreparation(
        importRequest = CryptoTrustAnchorImportRequest(
            accountId = request.accountId,
            scope = request.scope,
            scopeValue = request.scopeValue,
            source = CryptoTrustSource.OS_CA,
            materials = materials
        ),
        scannedAliases = scannedAliases,
        importedAliases = importedAliases,
        skippedAliases = skippedAliases,
        errors = errors
    )
}

internal fun AndroidOsCaImportPreparation.toResult(records: List<CryptoTrustRecord>): AndroidOsCaImportResult =
    AndroidOsCaImportResult(
        records = records,
        scannedAliases = scannedAliases,
        importedAliases = importedAliases,
        skippedAliases = skippedAliases,
        errors = errors
    )

private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256")
        .digest(bytes)
        .joinToString(separator = "") { byte -> "%02x".format(byte) }
