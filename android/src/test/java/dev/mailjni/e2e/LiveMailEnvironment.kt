package dev.mailjni.e2e

import dev.mailjni.AccountConfig
import dev.mailjni.Credential
import dev.mailjni.RuntimeConfig
import dev.mailjni.ServerConfig
import dev.mailjni.TlsMode
import dev.mailjni.manager.MailAccountProfile
import dev.mailjni.manager.MailProtocolConfig
import org.junit.Assume.assumeTrue
import java.nio.file.Files
import java.time.Instant
import java.util.UUID

internal data class LiveMailEnvironment(
    val email: String,
    val password: String,
    val imapHost: String,
    val imapPort: Int,
    val smtpHost: String,
    val smtpPort: Int,
    val timeoutMs: Long,
    val accountId: String,
    val runtimeConfig: RuntimeConfig
) {
    val accountConfig: AccountConfig
        get() = AccountConfig(
            email = email,
            username = email,
            credential = Credential.Password(password),
            imap = ServerConfig(imapHost, imapPort, TlsMode.Tls, timeoutMs),
            smtp = ServerConfig(smtpHost, smtpPort, TlsMode.Tls, timeoutMs)
        )

    val managerProfile: MailAccountProfile
        get() = MailAccountProfile(
            id = accountId,
            email = email,
            protocol = MailProtocolConfig.ImapSmtp(
                username = email,
                imap = ServerConfig(imapHost, imapPort, TlsMode.Tls, timeoutMs),
                smtp = ServerConfig(smtpHost, smtpPort, TlsMode.Tls, timeoutMs)
            )
        )

    fun uniqueSubject(prefix: String): String =
        "$prefix ${Instant.now()} ${UUID.randomUUID()}"

    companion object {
        fun fromEnvironment(): LiveMailEnvironment {
            val email = System.getenv("MAIL_JNI_LIVE_EMAIL").orEmpty()
            val password = System.getenv("MAIL_JNI_LIVE_PASSWORD").orEmpty()
            val imapHost = System.getenv("MAIL_JNI_LIVE_IMAP_HOST").orEmpty()
            val smtpHost = System.getenv("MAIL_JNI_LIVE_SMTP_HOST").orEmpty()
            assumeTrue(
                "Set MAIL_JNI_LIVE_EMAIL, MAIL_JNI_LIVE_PASSWORD, MAIL_JNI_LIVE_IMAP_HOST, " +
                    "and MAIL_JNI_LIVE_SMTP_HOST to run live Kotlin E2E tests",
                email.isNotBlank() && password.isNotBlank() && imapHost.isNotBlank() && smtpHost.isNotBlank()
            )

            val storePath = Files.createTempFile("mail-jni-live-e2e", ".json").toFile().also { it.deleteOnExit() }
            val timeoutMs = System.getenv("MAIL_JNI_LIVE_TIMEOUT_MS")?.toLongOrNull() ?: 30_000L
            return LiveMailEnvironment(
                email = email,
                password = password,
                imapHost = imapHost,
                imapPort = System.getenv("MAIL_JNI_LIVE_IMAP_PORT")?.toIntOrNull() ?: 993,
                smtpHost = smtpHost,
                smtpPort = System.getenv("MAIL_JNI_LIVE_SMTP_PORT")?.toIntOrNull() ?: 465,
                timeoutMs = timeoutMs,
                accountId = "live-e2e-${UUID.randomUUID()}",
                runtimeConfig = RuntimeConfig(
                    timeoutMs = timeoutMs,
                    logLevel = System.getenv("MAIL_JNI_LIVE_LOG_LEVEL") ?: "info",
                    localStorePath = storePath.absolutePath
                )
            )
        }
    }
}
