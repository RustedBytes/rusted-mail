package dev.mailjni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MailJsonTest {
    @Test
    fun pop3ConfigSerializesPlainTextTestEndpoint() {
        val json = JSONObject(
            MailJson.pop3Config(
                Pop3Config(
                    email = "alice@example.com",
                    username = "alice",
                    credential = Credential.Password("secret"),
                    server = Pop3ServerConfig(
                        host = "127.0.0.1",
                        port = 1110,
                        tls = Pop3TlsMode.PlainText,
                        timeoutMs = 5_000
                    )
                )
            )
        )

        assertEquals("alice@example.com", json.getString("email"))
        assertEquals("alice", json.getString("username"))
        assertEquals("password", json.getJSONObject("credential").getString("type"))
        assertEquals("secret", json.getJSONObject("credential").getString("secret"))
        assertEquals("plainText", json.getJSONObject("server").getString("tls"))
        assertEquals(5_000L, json.getJSONObject("server").getLong("timeoutMs"))
    }

    @Test
    fun pop3ResponsesParseIntoTypedModels() {
        val capabilitiesEnvelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONObject()
                    .put("entries", JSONArray(listOf("UIDL", "TOP")))
                    .put("uidl", true)
                    .put("top", true)
                    .put("user", true)
                    .put("starttls", false)
            )
            .toString()
        val listEnvelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONArray(
                    listOf(
                        JSONObject()
                            .put("sequenceNumber", 1)
                            .put("octets", 128)
                            .put("uniqueId", "message-1")
                    )
                )
            )
            .toString()
        val rawEnvelope = JSONObject()
            .put("ok", true)
            .put("value", JSONArray(listOf(0, 127, 128, 255)))
            .toString()

        val capabilities = MailJson.pop3Capabilities(capabilitiesEnvelope)
        val messages = MailJson.pop3Messages(listEnvelope)
        val raw = MailJson.pop3Raw(rawEnvelope)

        assertTrue(capabilities.uidl)
        assertEquals(listOf("UIDL", "TOP"), capabilities.entries)
        assertEquals(Pop3MessageInfo(1, 128, "message-1"), messages.single())
        assertTrue(raw.contentEquals(byteArrayOf(0, 127, -128, -1)))
    }

    @Test
    fun pop3RetrievedMessageParsesSharedMessageBody() {
        val envelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONObject()
                    .put(
                        "info",
                        JSONObject()
                            .put("sequenceNumber", 2)
                            .put("octets", 256)
                            .put("uniqueId", JSONObject.NULL)
                    )
                    .put(
                        "body",
                        JSONObject()
                            .put("uid", 2)
                            .put("subject", "POP3 test")
                            .put("text", "hello")
                            .put("raw", "")
                    )
            )
            .toString()

        val message = MailJson.pop3Message(envelope)

        assertEquals(2L, message.info.sequenceNumber)
        assertEquals("POP3 test", message.body.subject)
        assertEquals("hello", message.body.text)
    }

    @Test
    fun runtimeConfigSerializesDnsServers() {
        val json = JSONObject(
            MailJson.runtimeConfig(
                RuntimeConfig(dnsServers = listOf("1.1.1.1", "[2606:4700:4700::1111]:5353"))
            )
        )

        val dnsServers = json.getJSONArray("dnsServers")
        assertEquals("1.1.1.1", dnsServers.getString(0))
        assertEquals("[2606:4700:4700::1111]:5353", dnsServers.getString(1))
    }

    @Test
    fun runtimeConfigSerializesNestedDeveloperOptions() {
        val json = JSONObject(
            MailJson.runtimeConfig(
                RuntimeConfig(
                    network = NetworkConfig(
                        dnsServers = listOf("9.9.9.9"),
                        proxyUrl = "https://proxy.example",
                        userAgent = "example-mail/1.0",
                        requestTimeoutMs = 10_000,
                        allowedPorts = listOf(993, 587),
                        privateNetworkAllowlist = listOf("mail.internal.example", "10.0.0.10")
                    ),
                    security = SecurityConfig(
                        privateNetworkAllowlist = listOf("jmap.internal.example")
                    ),
                    limits = LimitsConfig(
                        maxMessageBytes = 4_000_000,
                        maxFetchLimit = 50,
                        maxLocalUpsertMessages = 25,
                        defaultLocalSearchLimit = 10,
                        maxLocalSearchLimit = 40,
                        maxOfflinePayloadBytes = 8192
                    ),
                    sending = SendingConfig(
                        allowedSmtpAuthMechanisms = listOf(SmtpAuthMechanism.PLAIN),
                        allowAttachmentPaths = false
                    ),
                    discovery = DiscoveryConfig(
                        thunderbirdIspdb = false,
                        timeoutMs = 1500
                    ),
                    fetch = FetchBehaviorConfig(
                        summaryPreviewStrategy = SummaryPreviewStrategy.BOUNDED,
                        summaryPreviewBytes = 2048
                    )
                )
            )
        )

        assertEquals(
            "9.9.9.9",
            json.getJSONObject("network").getJSONArray("dnsServers").getString(0)
        )
        assertEquals("https://proxy.example", json.getJSONObject("network").getString("proxyUrl"))
        assertEquals(
            "mail.internal.example",
            json.getJSONObject("network").getJSONArray("privateNetworkAllowlist").getString(0)
        )
        assertEquals(
            "jmap.internal.example",
            json.getJSONObject("security").getJSONArray("privateNetworkAllowlist").getString(0)
        )
        assertEquals(50, json.getJSONObject("limits").getInt("maxFetchLimit"))
        assertEquals(25, json.getJSONObject("limits").getInt("maxLocalUpsertMessages"))
        assertEquals(10, json.getJSONObject("limits").getInt("defaultLocalSearchLimit"))
        assertEquals(40, json.getJSONObject("limits").getInt("maxLocalSearchLimit"))
        assertEquals(8192L, json.getJSONObject("limits").getLong("maxOfflinePayloadBytes"))
        assertEquals(
            "PLAIN",
            json.getJSONObject("sending").getJSONArray("allowedSmtpAuthMechanisms").getString(0)
        )
        assertEquals(false, json.getJSONObject("sending").getBoolean("allowAttachmentPaths"))
        assertEquals(false, json.getJSONObject("discovery").getBoolean("thunderbirdIspdb"))
        assertEquals("BOUNDED", json.getJSONObject("fetch").getString("summaryPreviewStrategy"))
        assertEquals(2048L, json.getJSONObject("fetch").getLong("summaryPreviewBytes"))
    }

    @Test
    fun capabilitiesParsesCompressDeflate() {
        val envelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONObject()
                    .put("imap4rev1", true)
                    .put("imap4rev2", false)
                    .put("starttls", true)
                    .put("loginDisabled", false)
                    .put("idle", true)
                    .put("namespace", true)
                    .put("quota", false)
                    .put("sort", false)
                    .put("thread", false)
                    .put("unselect", true)
                    .put("condstore", false)
                    .put("qresync", false)
                    .put("moveExt", true)
                    .put("uidplus", true)
                    .put("literalPlus", true)
                    .put("literalMinus", false)
                    .put("enable", true)
                    .put("compressDeflate", true)
                    .put("authPlain", true)
                    .put("authLogin", false)
                    .put("authXoauth2", true)
                    .put("authOauthbearer", false)
            )
            .toString()

        val capabilities = MailJson.capabilities(envelope)

        assertTrue(capabilities.compressDeflate)
    }

    @Test
    fun providerDiscoveryParsesSourceAndServers() {
        val envelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONObject()
                    .put("provider", "Example Mail")
                    .put("domains", listOf("example.com"))
                    .put(
                        "imap",
                        JSONObject()
                            .put("host", "imap.example.com")
                            .put("port", 993)
                            .put("tls", "tls")
                            .put("timeoutMs", 30_000)
                    )
                    .put(
                        "smtp",
                        JSONObject()
                            .put("host", "smtp.example.com")
                            .put("port", 587)
                            .put("tls", "startTls")
                            .put("timeoutMs", 30_000)
                    )
                    .put("authNotes", "Discovered from DNS SRV records.")
                    .put("source", "DNS_SRV")
            )
            .toString()

        val discovery = MailJson.providerDiscovery(envelope)

        assertEquals("Example Mail", discovery.provider)
        assertEquals(listOf("example.com"), discovery.domains)
        assertEquals("imap.example.com", discovery.imap.host)
        assertEquals(TlsMode.Tls, discovery.imap.tls)
        assertEquals("smtp.example.com", discovery.smtp.host)
        assertEquals(TlsMode.StartTls, discovery.smtp.tls)
        assertEquals(ProviderDiscoverySource.DNS_SRV, discovery.source)
    }

    @Test
    fun sendRequestSerializesOutboundCrypto() {
        val json = JSONObject(
            MailJson.sendRequest(
                SendRequest(
                    to = listOf("recipient@example.com"),
                    subject = "Signed",
                    text = "Body",
                    crypto = OutboundCrypto(
                        protocol = CryptoProtocol.OPENPGP,
                        mode = OutboundCryptoMode.SIGN,
                        signer = CryptoSigner(
                            privateMaterial = CryptoKeyMaterial(
                                format = CryptoKeyFormat.ARMORED,
                                value = "private-key",
                                passphrase = "secret"
                            )
                        ),
                        detachedSignature = true
                    )
                )
            )
        )

        val crypto = json.getJSONObject("crypto")
        assertEquals("OPENPGP", crypto.getString("protocol"))
        assertEquals("SIGN", crypto.getString("mode"))
        assertTrue(crypto.getBoolean("detachedSignature"))
        assertEquals("ARMORED", crypto.getJSONObject("signer").getJSONObject("privateMaterial").getString("format"))
    }

    @Test
    fun bodyOptionsSerializesCryptoDecryption() {
        val json = JSONObject(
            MailJson.bodyOptions(
                BodyOptions(
                    mailbox = "Archive",
                    cryptoDecryption = CryptoDecryptionOptions(
                        materials = listOf(
                            CryptoKeyMaterial(
                                format = CryptoKeyFormat.ARMORED,
                                value = "private-key",
                                passphrase = "secret"
                            )
                        )
                    )
                )
            )
        )

        val decryption = json.getJSONObject("cryptoDecryption")
        val material = decryption.getJSONArray("materials").getJSONObject(0)
        assertEquals("Archive", json.getString("mailbox"))
        assertEquals(false, json.getBoolean("includeRaw"))
        assertEquals("ARMORED", material.getString("format"))
        assertEquals("private-key", material.getString("value"))
        assertEquals("secret", material.getString("passphrase"))
    }

    @Test
    fun bodyOptionsCanExplicitlyRequestRawPayload() {
        val json = JSONObject(
            MailJson.bodyOptions(
                BodyOptions(includeRaw = true)
            )
        )

        assertTrue(json.getBoolean("includeRaw"))
    }

    @Test
    fun bodyOptionsSerializesCryptoVerificationTrustPolicy() {
        val json = JSONObject(
            MailJson.bodyOptions(
                BodyOptions(
                    cryptoVerification = CryptoVerificationOptions(
                        materials = listOf(
                            CryptoKeyMaterial(
                                format = CryptoKeyFormat.ARMORED,
                                value = "public-key"
                            )
                        ),
                        trustedSignerIds = listOf("ABCDEF123456"),
                        rejectedSignerIds = listOf("DEADBEEF01234567"),
                        requireSigned = true,
                        requireValidSignature = true,
                        requireTrustedSigner = true
                    )
                )
            )
        )

        val verification = json.getJSONObject("cryptoVerification")
        assertEquals("public-key", verification.getJSONArray("materials").getJSONObject(0).getString("value"))
        assertEquals("ABCDEF123456", verification.getJSONArray("trustedSignerIds").getString(0))
        assertEquals("DEADBEEF01234567", verification.getJSONArray("rejectedSignerIds").getString(0))
        assertTrue(verification.getBoolean("requireSigned"))
        assertTrue(verification.getBoolean("requireValidSignature"))
        assertTrue(verification.getBoolean("requireTrustedSigner"))
    }

    @Test
    fun bodyOptionsSerializesSecureCryptoVerificationProfile() {
        val json = JSONObject(
            MailJson.bodyOptions(
                BodyOptions(
                    cryptoVerification = CryptoVerificationOptions.secure(
                        trustedSignerIds = listOf("ABCDEF123456"),
                        rejectedSignerIds = listOf("DEADBEEF01234567")
                    )
                )
            )
        )

        val verification = json.getJSONObject("cryptoVerification")
        assertEquals("ABCDEF123456", verification.getJSONArray("trustedSignerIds").getString(0))
        assertEquals("DEADBEEF01234567", verification.getJSONArray("rejectedSignerIds").getString(0))
        assertTrue(verification.getBoolean("requireSigned"))
        assertTrue(verification.getBoolean("requireValidSignature"))
        assertTrue(verification.getBoolean("requireTrustedSigner"))
    }

    @Test
    fun cryptoTrustRecordSerializesAndParses() {
        val record = CryptoTrustRecord(
            id = "alice-smime",
            accountId = "me@example.com",
            scope = CryptoTrustScope.CONTACT,
            scopeValue = "alice@example.com",
            protocol = CryptoProtocol.SMIME,
            kind = CryptoTrustRecordKind.SMIME_TRUST_ANCHOR,
            material = CryptoKeyMaterial(
                format = CryptoKeyFormat.PEM,
                value = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
            ),
            signerIds = listOf("sha256:abc"),
            issuerSerialIds = listOf("issuerSerial:def:01"),
            decision = CryptoTrustDecision.TRUSTED,
            source = CryptoTrustSource.OCSP,
            sourceUri = "https://ocsp.example.com/check",
            sourceHeader = "Autocrypt: addr=alice@example.com",
            confidence = 80,
            revocationStatus = CryptoRevocationStatus.GOOD,
            revocationCheckedAtMs = 30,
            revocationNextCheckAtMs = 40,
            revocationError = "cached",
            validFromMs = 10,
            validUntilMs = 20,
            supersedesRecordId = "old",
            createdAtMs = 1,
            updatedAtMs = 2
        )
        val request = JSONObject(MailJson.cryptoTrustRecordUpsert(record))
        val json = request.getJSONObject("record")

        assertEquals("alice-smime", json.getString("id"))
        assertEquals("CONTACT", json.getString("scope"))
        assertEquals("SMIME_TRUST_ANCHOR", json.getString("kind"))
        assertEquals("sha256:abc", json.getJSONArray("signerIds").getString(0))
        assertEquals("issuerSerial:def:01", json.getJSONArray("issuerSerialIds").getString(0))
        assertEquals("OCSP", json.getString("source"))
        assertEquals("GOOD", json.getString("revocationStatus"))

        val envelope = JSONObject()
            .put("ok", true)
            .put("value", JSONArray().put(json))
            .toString()
        val parsed = MailJson.cryptoTrustRecords(envelope).single()
        assertEquals(record, parsed)
    }

    @Test
    fun cryptoTrustListRequestSerializesFilters() {
        val json = JSONObject(
            MailJson.cryptoTrustRecordListRequest(
                CryptoTrustRecordListRequest(
                    accountId = "me@example.com",
                    scope = CryptoTrustScope.DOMAIN,
                    scopeValue = "example.com",
                    protocol = CryptoProtocol.OPENPGP,
                    includeExpired = true
                )
            )
        )

        assertEquals("me@example.com", json.getString("accountId"))
        assertEquals("DOMAIN", json.getString("scope"))
        assertEquals("example.com", json.getString("scopeValue"))
        assertEquals("OPENPGP", json.getString("protocol"))
        assertTrue(json.getBoolean("includeExpired"))
    }

    @Test
    fun cryptoTrustPolicySerializesAndParses() {
        val policy = CryptoTrustPolicy(
            accountId = "me@example.com",
            tofu = CryptoTrustDiscoveryMode.PENDING_ONLY,
            autocrypt = CryptoTrustDiscoveryMode.DISABLED,
            wkd = CryptoTrustDiscoveryMode.PENDING_ONLY,
            osCaImport = CryptoTrustDiscoveryMode.DISABLED,
            revocation = CryptoRevocationMode.HARD_FAIL,
            networkTimeoutMs = 5000,
            cacheTtlMs = 120000,
            createdAtMs = 1,
            updatedAtMs = 2
        )
        val request = JSONObject(MailJson.cryptoTrustPolicyUpsert(policy))
        val json = request.getJSONObject("policy")

        assertEquals("PENDING_ONLY", json.getString("tofu"))
        assertEquals("HARD_FAIL", json.getString("revocation"))

        val envelope = JSONObject()
            .put("ok", true)
            .put("value", json)
            .toString()
        assertEquals(policy, MailJson.cryptoTrustPolicy(envelope))
    }

    @Test
    fun cryptoTrustAnchorImportRequestSerializes() {
        val json = JSONObject(
            MailJson.cryptoTrustAnchorImportRequest(
                CryptoTrustAnchorImportRequest(
                    accountId = "me@example.com",
                    scope = CryptoTrustScope.DOMAIN,
                    scopeValue = "example.com",
                    source = CryptoTrustSource.ENTERPRISE_CA,
                    materials = listOf(
                        CryptoKeyMaterial(
                            format = CryptoKeyFormat.PEM,
                            value = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                        )
                    )
                )
            )
        )

        assertEquals("me@example.com", json.getString("accountId"))
        assertEquals("DOMAIN", json.getString("scope"))
        assertEquals("example.com", json.getString("scopeValue"))
        assertEquals("ENTERPRISE_CA", json.getString("source"))
        assertEquals("PEM", json.getJSONArray("materials").getJSONObject(0).getString("format"))
    }

    @Test
    fun bodyParsesCryptoStatus() {
        val envelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                JSONObject()
                    .put("uid", 42)
                    .put("to", emptyList<String>())
                    .put("cc", emptyList<String>())
                    .put("replyTo", emptyList<String>())
                    .put("inReplyTo", emptyList<String>())
                    .put("references", emptyList<String>())
                    .put("headers", emptyList<String>())
                    .put("listUnsubscribe", emptyList<String>())
                    .put("textParts", emptyList<String>())
                    .put("htmlParts", emptyList<String>())
                    .put("attachments", emptyList<String>())
                    .put("raw", "")
                    .put(
                        "crypto",
                        JSONObject()
                            .put("protocol", "SMIME")
                            .put("signed", true)
                            .put("encrypted", false)
                            .put("signatureStatus", "UNKNOWN_KEY")
                            .put("trustStatus", "UNVERIFIED")
                            .put("policyStatus", "FAILED")
                            .put("signerIds", listOf("alice@example.com"))
                            .put("errors", emptyList<String>())
                    )
            )
            .toString()

        val body = MailJson.body(envelope)

        assertEquals(CryptoProtocol.SMIME, body.crypto.protocol)
        assertTrue(body.crypto.signed)
        assertEquals(CryptoSignatureStatus.UNKNOWN_KEY, body.crypto.signatureStatus)
        assertEquals(CryptoTrustStatus.UNVERIFIED, body.crypto.trustStatus)
        assertEquals(CryptoPolicyStatus.FAILED, body.crypto.policyStatus)
        assertEquals(listOf("alice@example.com"), body.crypto.signerIds)
    }

    @Test
    fun summaryParsesCryptoStatus() {
        val envelope = JSONObject()
            .put("ok", true)
            .put(
                "value",
                listOf(
                    JSONObject()
                        .put("seq", 1)
                        .put("uid", 42)
                        .put("flags", emptyList<String>())
                        .put("to", emptyList<String>())
                        .put("cc", emptyList<String>())
                        .put("replyTo", emptyList<String>())
                        .put("headers", emptyList<String>())
                        .put("listUnsubscribe", emptyList<String>())
                        .put("attachmentCount", 0)
                        .put(
                            "crypto",
                            JSONObject()
                                .put("protocol", "OPENPGP")
                                .put("signed", true)
                                .put("encrypted", true)
                                .put("signatureStatus", "UNKNOWN_KEY")
                                .put("trustStatus", "UNKNOWN")
                                .put("policyStatus", "NOT_CONFIGURED")
                                .put("signerIds", emptyList<String>())
                                .put("errors", emptyList<String>())
                        )
                )
            )
            .toString()

        val summary = MailJson.summaries(envelope).single()

        assertEquals(CryptoProtocol.OPENPGP, summary.crypto.protocol)
        assertTrue(summary.crypto.signed)
        assertTrue(summary.crypto.encrypted)
        assertEquals(CryptoSignatureStatus.UNKNOWN_KEY, summary.crypto.signatureStatus)
        assertEquals(CryptoTrustStatus.UNKNOWN, summary.crypto.trustStatus)
        assertEquals(CryptoPolicyStatus.NOT_CONFIGURED, summary.crypto.policyStatus)
    }

    @Test
    fun serializesJmapEmailQueryOrderingAndPaging() {
        val defaults = JSONObject(MailJson.jmapEmailQueryRequest(JmapEmailQueryRequest()))
        assertEquals(false, defaults.getBoolean("descending"))
        assertEquals(false, defaults.has("position"))
        assertEquals(false, defaults.has("limit"))

        val json = JSONObject(
            MailJson.jmapEmailQueryRequest(
                JmapEmailQueryRequest(
                    sort = listOf(JmapEmailSort.RECEIVED_AT),
                    descending = true,
                    position = 50,
                    limit = 25,
                    calculateTotal = true
                )
            )
        )
        assertEquals("RECEIVED_AT", json.getJSONArray("sort").getString(0))
        assertEquals(true, json.getBoolean("descending"))
        assertEquals(50, json.getInt("position"))
        assertEquals(25, json.getInt("limit"))
        assertEquals(true, json.getBoolean("calculateTotal"))
    }
}
