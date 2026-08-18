package dev.mailjni

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal fun envelopeValue(envelopeJson: String): JSONObject {
    try {
        val envelope = JSONObject(envelopeJson)
        if (envelope.getBoolean("ok")) {
            return envelope.optJSONObject("value") ?: JSONObject()
        }
        throw mailJsonError(envelope.getJSONObject("error"))
    } catch (error: JSONException) {
        throw MailError(MailErrorCode.INTERNAL, "invalid native response envelope: ${error.message}")
    }
}

internal fun envelopeValueArray(envelopeJson: String): JSONArray {
    try {
        val envelope = JSONObject(envelopeJson)
        if (envelope.getBoolean("ok")) {
            return envelope.getJSONArray("value")
        }
        throw mailJsonError(envelope.getJSONObject("error"))
    } catch (error: JSONException) {
        throw MailError(MailErrorCode.INTERNAL, "invalid native response envelope: ${error.message}")
    }
}

private fun mailJsonError(error: JSONObject): MailError {
    val code = try {
        enumValueOf<MailErrorCode>(error.optString("code"))
    } catch (enumError: IllegalArgumentException) {
        MailErrorCode.INTERNAL
    }
    return MailError(code, error.optString("message", "native operation failed"))
}

internal fun jsonStringArray(values: List<String>): JSONArray = JSONArray(values)

internal fun jsonIntArray(values: List<Int>): JSONArray = JSONArray(values)

internal fun jsonCredential(credential: Credential): JSONObject = when (credential) {
    is Credential.Password -> JSONObject()
        .put("type", "password")
        .put("secret", credential.secret)
    is Credential.OAuth -> JSONObject()
        .put("type", "oAuth")
        .put("accessToken", credential.accessToken)
}

internal fun jsonServer(config: ServerConfig): JSONObject = JSONObject()
    .put("host", config.host)
    .put("port", config.port)
    .put(
        "tls",
        when (config.tls) {
            TlsMode.Tls -> "tls"
            TlsMode.StartTls -> "startTls"
        }
    )
    .put("timeoutMs", config.timeoutMs)

internal fun jsonServerConfig(value: JSONObject): ServerConfig = ServerConfig(
    host = value.getString("host"),
    port = value.getInt("port"),
    tls = when (value.getString("tls")) {
        "tls" -> TlsMode.Tls
        "startTls" -> TlsMode.StartTls
        else -> throw MailError(MailErrorCode.INTERNAL, "unknown tls mode: ${value.getString("tls")}")
    },
    timeoutMs = value.getLong("timeoutMs")
)

internal fun jsonHeaders(values: List<HeaderEntry>): JSONArray = JSONArray(values.map {
    JSONObject()
        .put("name", it.name)
        .put("value", it.value)
})

internal fun jsonMessageHeaders(values: List<MessageHeader>): JSONArray = JSONArray(values.map {
    JSONObject()
        .put("name", it.name)
        .put("value", it.value)
})

internal fun jsonCryptoKeyMaterial(material: CryptoKeyMaterial): JSONObject = JSONObject()
    .put("format", material.format.name)
    .put("value", material.value)
    .putOpt("passphrase", material.passphrase)

internal fun jsonCryptoKeyMaterial(value: JSONObject): CryptoKeyMaterial = CryptoKeyMaterial(
    format = enumJsonValue(value.getString("format"), "cryptoKeyFormat"),
    value = value.getString("value"),
    passphrase = value.optStringOrNull("passphrase")
)

internal fun jsonMessageCryptoStatus(value: JSONObject): MessageCryptoStatus = MessageCryptoStatus(
    protocol = value.optStringOrNull("protocol")?.let { enumJsonValue<CryptoProtocol>(it, "protocol") },
    signed = value.optBoolean("signed", false),
    encrypted = value.optBoolean("encrypted", false),
    signatureStatus = value.optStringOrNull("signatureStatus")
        ?.let { enumJsonValue<CryptoSignatureStatus>(it, "signatureStatus") }
        ?: CryptoSignatureStatus.NOT_SIGNED,
    trustStatus = value.optStringOrNull("trustStatus")
        ?.let { enumJsonValue<CryptoTrustStatus>(it, "trustStatus") }
        ?: CryptoTrustStatus.NOT_SIGNED,
    policyStatus = value.optStringOrNull("policyStatus")
        ?.let { enumJsonValue<CryptoPolicyStatus>(it, "policyStatus") }
        ?: CryptoPolicyStatus.NOT_CONFIGURED,
    signerIds = value.optJSONArray("signerIds").orEmptyJsonArray().mapJsonStrings(),
    errors = value.optJSONArray("errors").orEmptyJsonArray().mapJsonStrings()
)

internal fun JSONObject.optStringOrNull(name: String): String? =
    if (isNull(name)) null else optString(name)

internal fun JSONObject.optLongOrNull(name: String): Long? =
    if (isNull(name)) null else optLong(name)

internal fun JSONObject.optIntOrNull(name: String): Int? =
    if (isNull(name)) null else optInt(name)

internal inline fun <reified T : Enum<T>> enumJsonValue(value: String, field: String): T =
    try {
        enumValueOf<T>(value)
    } catch (error: IllegalArgumentException) {
        throw MailError(MailErrorCode.INTERNAL, "unknown $field value: $value")
    }

internal fun JSONArray?.orEmptyJsonArray(): JSONArray = this ?: JSONArray()

internal inline fun <T> JSONArray.mapJsonObjects(transform: (JSONObject) -> T): List<T> =
    mapJsonValues { transform(getJSONObject(it)) }

internal fun JSONArray.mapJsonStrings(): List<String> =
    mapJsonValues { getString(it) }

internal fun JSONArray.mapJsonLongs(): List<Long> =
    mapJsonValues { getLong(it) }

internal inline fun <T> JSONArray.mapJsonValues(transform: (Int) -> T): List<T> =
    List(length()) { index -> transform(index) }
