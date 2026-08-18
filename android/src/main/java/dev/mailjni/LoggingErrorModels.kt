package dev.mailjni

import org.json.JSONObject

data class MailLogEvent(
    val level: String,
    val target: String,
    val message: String,
    val fields: Map<String, String>
) {
    companion object {
        fun parse(eventJson: String): MailLogEvent {
            val value = JSONObject(eventJson)
            val fieldValues = value.optJSONObject("fields")
            val fields = mutableMapOf<String, String>()
            if (fieldValues != null) {
                val keys = fieldValues.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    val fieldValue = fieldValues.opt(key)
                    if (fieldValue != null && fieldValue != JSONObject.NULL) {
                        fields[key] = fieldValue.toString()
                    }
                }
            }

            return MailLogEvent(
                level = value.optString("level"),
                target = value.optString("target"),
                message = value.optString("message"),
                fields = fields
            )
        }
    }
}

data class MailError(
    val code: MailErrorCode,
    override val message: String
) : RuntimeException(message)

enum class MailErrorCode {
    NETWORK,
    TLS,
    AUTH,
    UNSUPPORTED_AUTH,
    CRYPTO,
    INVALID_REQUEST,
    NOT_FOUND,
    CANCELLED,
    SERVER,
    INTERNAL
}

fun interface MailLogger {
    fun onMailJniLog(eventJson: String)
}

fun interface MailOAuthTokenProvider {
    fun refreshAccessToken(email: String, username: String): String?
}
