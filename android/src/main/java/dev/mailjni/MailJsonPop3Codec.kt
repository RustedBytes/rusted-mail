package dev.mailjni

import org.json.JSONObject

internal object MailJsonPop3Codec {
    fun config(config: Pop3Config): String = JSONObject()
        .put("email", config.email)
        .put("username", config.username)
        .put("credential", jsonCredential(config.credential))
        .put(
            "server",
            JSONObject()
                .put("host", config.server.host)
                .put("port", config.server.port)
                .put(
                    "tls",
                    when (config.server.tls) {
                        Pop3TlsMode.Tls -> "tls"
                        Pop3TlsMode.StartTls -> "startTls"
                        Pop3TlsMode.PlainText -> "plainText"
                    }
                )
                .put("timeoutMs", config.server.timeoutMs)
        )
        .toString()

    fun capabilities(envelopeJson: String): Pop3Capabilities {
        val value = envelopeValue(envelopeJson)
        return Pop3Capabilities(
            entries = value.getJSONArray("entries").mapJsonStrings(),
            uidl = value.getBoolean("uidl"),
            top = value.getBoolean("top"),
            user = value.getBoolean("user"),
            starttls = value.getBoolean("starttls")
        )
    }

    fun status(envelopeJson: String): Pop3MailboxStatus {
        val value = envelopeValue(envelopeJson)
        return Pop3MailboxStatus(
            messageCount = value.getLong("messageCount"),
            totalOctets = value.getLong("totalOctets")
        )
    }

    fun messages(envelopeJson: String): List<Pop3MessageInfo> =
        envelopeValueArray(envelopeJson).mapJsonObjects(::messageInfo)

    fun message(envelopeJson: String): Pop3Message {
        val value = envelopeValue(envelopeJson)
        return Pop3Message(
            info = messageInfo(value.getJSONObject("info")),
            body = MailJsonImapMessageCodec.body(value.getJSONObject("body"))
        )
    }

    fun raw(envelopeJson: String): ByteArray {
        val value = envelopeValueArray(envelopeJson)
        return ByteArray(value.length()) { index -> value.getInt(index).toByte() }
    }

    private fun messageInfo(value: JSONObject): Pop3MessageInfo = Pop3MessageInfo(
        sequenceNumber = value.getLong("sequenceNumber"),
        octets = value.getLong("octets"),
        uniqueId = value.optStringOrNull("uniqueId")
    )
}
