package dev.mailjni

import java.math.BigInteger
import java.security.Principal
import java.security.PublicKey
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidOsCaImportTest {
    @Test
    fun importsSystemRootsByDefaultAndBuildsOsCaRequest() = runTest {
        val store = FakeCertificateStore(
            mapOf(
                "user:profile" to FakeX509Certificate(byteArrayOf(1, 2, 3)),
                "system:two" to FakeX509Certificate(byteArrayOf(4, 5, 6)),
                "system:one" to FakeX509Certificate(byteArrayOf(7, 8, 9))
            )
        )
        var captured: CryptoTrustAnchorImportRequest? = null

        val result = MailStoreClient.importAndroidOsTrustAnchors(
            request = AndroidOsCaImportRequest(
                accountId = "me@example.com",
                scope = CryptoTrustScope.DOMAIN,
                scopeValue = "example.com"
            ),
            certificateStore = store,
            base64Encoder = ::testBase64,
            importer = { request ->
                captured = request
                request.materials.mapIndexed { index, material ->
                    CryptoTrustRecord(
                        id = "record-$index",
                        accountId = request.accountId,
                        scope = request.scope ?: CryptoTrustScope.ACCOUNT,
                        scopeValue = request.scopeValue.orEmpty(),
                        protocol = CryptoProtocol.SMIME,
                        kind = CryptoTrustRecordKind.SMIME_TRUST_ANCHOR,
                        material = material,
                        decision = CryptoTrustDecision.TRUSTED,
                        source = request.source
                    )
                }
            }
        )

        assertEquals(listOf("system:one", "system:two", "user:profile"), result.scannedAliases)
        assertEquals(listOf("system:one", "system:two"), result.importedAliases)
        assertEquals(listOf("user:profile"), result.skippedAliases)
        assertEquals(2, result.records.size)
        assertEquals(CryptoTrustSource.OS_CA, captured?.source)
        assertEquals(CryptoTrustScope.DOMAIN, captured?.scope)
        assertEquals("example.com", captured?.scopeValue)
        assertEquals(CryptoKeyFormat.DER_BASE64, captured?.materials?.first()?.format)
        assertEquals(testBase64(byteArrayOf(7, 8, 9)), captured?.materials?.first()?.value)
    }

    @Test
    fun importsUserRootsOnlyWhenRequestedAndSkipsDuplicates() = runTest {
        val store = FakeCertificateStore(
            mapOf(
                "system:duplicate" to FakeX509Certificate(byteArrayOf(1, 1, 1)),
                "user:duplicate" to FakeX509Certificate(byteArrayOf(1, 1, 1)),
                "user:unique" to FakeX509Certificate(byteArrayOf(2, 2, 2))
            )
        )

        val result = MailStoreClient.importAndroidOsTrustAnchors(
            request = AndroidOsCaImportRequest(
                accountId = "me@example.com",
                includeUserInstalled = true
            ),
            certificateStore = store,
            base64Encoder = ::testBase64,
            importer = { request -> request.materials.map { importedRecord(it, request.source) } }
        )

        assertEquals(listOf("system:duplicate", "user:duplicate", "user:unique"), result.scannedAliases)
        assertEquals(listOf("system:duplicate", "user:unique"), result.importedAliases)
        assertEquals(listOf("user:duplicate"), result.skippedAliases)
        assertEquals(2, result.records.size)
    }

    @Test
    fun skipsNonX509CertificatesAndReturnsErrorsForEmptyImport() = runTest {
        val store = FakeCertificateStore(
            mapOf(
                "system:not-x509" to FakeCertificate(byteArrayOf(1, 2, 3))
            )
        )

        val result = MailStoreClient.importAndroidOsTrustAnchors(
            request = AndroidOsCaImportRequest(accountId = "me@example.com"),
            certificateStore = store,
            base64Encoder = ::testBase64,
            importer = { error("importer should not be called") }
        )

        assertEquals(emptyList<CryptoTrustRecord>(), result.records)
        assertEquals(listOf("system:not-x509"), result.skippedAliases)
        assertTrue(result.errors.any { it.contains("non-X509") })
        assertTrue(result.errors.any { it.contains("No importable") })
    }

    @Test
    fun unavailableStoreReturnsErrorWithoutCallingImporter() = runTest {
        val result = MailStoreClient.importAndroidOsTrustAnchors(
            request = AndroidOsCaImportRequest(accountId = "me@example.com"),
            certificateStore = ThrowingCertificateStore,
            base64Encoder = ::testBase64,
            importer = { error("importer should not be called") }
        )

        assertEquals(emptyList<CryptoTrustRecord>(), result.records)
        assertEquals(emptyList<String>(), result.scannedAliases)
        assertTrue(result.errors.any { it.contains("unavailable") })
    }

    private fun importedRecord(
        material: CryptoKeyMaterial,
        source: CryptoTrustSource
    ): CryptoTrustRecord = CryptoTrustRecord(
        id = material.value,
        accountId = "me@example.com",
        scope = CryptoTrustScope.ACCOUNT,
        scopeValue = "me@example.com",
        protocol = CryptoProtocol.SMIME,
        kind = CryptoTrustRecordKind.SMIME_TRUST_ANCHOR,
        material = material,
        decision = CryptoTrustDecision.TRUSTED,
        source = source
    )

    private fun testBase64(bytes: ByteArray): String =
        java.util.Base64.getEncoder().encodeToString(bytes)
}

private class FakeCertificateStore(
    private val certificates: Map<String, Certificate>
) : AndroidCertificateStore {
    override fun aliases(): List<String> = certificates.keys.toList()
    override fun certificate(alias: String): Certificate? = certificates[alias]
}

private object ThrowingCertificateStore : AndroidCertificateStore {
    override fun aliases(): List<String> = error("not available")
    override fun certificate(alias: String): Certificate? = null
}

private class FakeCertificate(
    private val der: ByteArray
) : Certificate("FAKE") {
    override fun getEncoded(): ByteArray = der
    override fun verify(key: PublicKey?) = Unit
    override fun verify(key: PublicKey?, sigProvider: String?) = Unit
    override fun toString(): String = "FakeCertificate"
    override fun getPublicKey(): PublicKey = FakePublicKey
}

private class FakeX509Certificate(
    private val der: ByteArray
) : X509Certificate() {
    override fun getEncoded(): ByteArray = der
    override fun checkValidity() = Unit
    override fun checkValidity(date: Date?) = Unit
    override fun getVersion(): Int = 3
    override fun getSerialNumber(): BigInteger = BigInteger.ONE
    override fun getIssuerDN(): Principal = X500Principal("CN=Fake Issuer")
    override fun getSubjectDN(): Principal = X500Principal("CN=Fake Subject")
    override fun getNotBefore(): Date = Date(0)
    override fun getNotAfter(): Date = Date(Long.MAX_VALUE)
    override fun getTBSCertificate(): ByteArray = der
    override fun getSignature(): ByteArray = byteArrayOf()
    override fun getSigAlgName(): String = "NONE"
    override fun getSigAlgOID(): String = "0.0"
    override fun getSigAlgParams(): ByteArray? = null
    override fun getIssuerUniqueID(): BooleanArray? = null
    override fun getSubjectUniqueID(): BooleanArray? = null
    override fun getKeyUsage(): BooleanArray? = null
    override fun getBasicConstraints(): Int = -1
    override fun verify(key: PublicKey?) = Unit
    override fun verify(key: PublicKey?, sigProvider: String?) = Unit
    override fun toString(): String = "FakeX509Certificate"
    override fun getPublicKey(): PublicKey = FakePublicKey
    override fun hasUnsupportedCriticalExtension(): Boolean = false
    override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getExtensionValue(oid: String?): ByteArray? = null
}

private object FakePublicKey : PublicKey {
    override fun getAlgorithm(): String = "NONE"
    override fun getFormat(): String = "RAW"
    override fun getEncoded(): ByteArray = byteArrayOf()
}
