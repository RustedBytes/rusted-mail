package dev.mailjni

object TursoCloudNativeClient {
    suspend fun request(configJson: String, requestJson: String): String =
        nativeCall(
            start = { continuation -> MailNative.tursoCloudRequest(configJson, requestJson, continuation) },
            parse = MailJson::rawValue
        )
}
