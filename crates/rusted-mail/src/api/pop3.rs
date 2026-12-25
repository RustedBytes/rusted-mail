//! Typed POP3 account configuration, results, and owned session.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::{
    BodyOptions, Credentials, Error, MessageBody, duration_ms, invalid, require_text, to_json,
};

/// Transport security mode for a POP3 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pop3TlsMode {
    /// Establish TLS immediately after connecting, conventionally on port 995.
    Tls,
    /// Connect in plaintext and upgrade with the POP3 `STLS` command.
    StartTls,
    /// Keep the entire session in plaintext.
    ///
    /// Passwords and message contents are exposed to the network. Use this
    /// only for explicitly trusted, isolated local test services.
    PlainText,
}

/// Connection settings for a POP3 server.
#[derive(Debug, Clone)]
pub struct Pop3ServerConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) tls: Pop3TlsMode,
    pub(crate) timeout: Duration,
}

impl Pop3ServerConfig {
    /// Creates an implicit-TLS POP3 endpoint.
    #[must_use]
    pub fn tls(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port, Pop3TlsMode::Tls)
    }

    /// Creates a POP3 endpoint that upgrades using `STLS`.
    #[must_use]
    pub fn start_tls(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port, Pop3TlsMode::StartTls)
    }

    /// Creates an explicitly plaintext POP3 endpoint.
    #[must_use]
    pub fn plain_text(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port, Pop3TlsMode::PlainText)
    }

    /// Creates a POP3 endpoint with an explicit transport-security mode.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16, tls: Pop3TlsMode) -> Self {
        Self {
            host: host.into(),
            port,
            tls,
            timeout: Duration::from_secs(30),
        }
    }

    /// Sets the connection and per-command timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`] for a zero or unrepresentable timeout.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        duration_ms(timeout)?;
        self.timeout = timeout;
        Ok(self)
    }

    /// Returns the configured hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the configured port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the configured transport-security mode.
    #[must_use]
    pub fn tls_mode(&self) -> Pop3TlsMode {
        self.tls
    }

    /// Returns the connection and per-command timeout.
    #[must_use]
    pub fn connection_timeout(&self) -> Duration {
        self.timeout
    }
}

/// Configuration for one POP3 mailbox login.
#[derive(Clone)]
pub struct Pop3AccountConfig {
    pub(crate) email: String,
    pub(crate) username: String,
    pub(crate) credential: Credentials,
    pub(crate) server: Pop3ServerConfig,
}

impl Pop3AccountConfig {
    /// Starts a POP3 account builder. The username initially matches the email.
    pub fn builder(email: impl Into<String>) -> Pop3AccountConfigBuilder {
        let email = email.into();
        Pop3AccountConfigBuilder {
            username: email.clone(),
            email,
            credentials: None,
            server: None,
        }
    }

    /// Returns the account email address.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Returns the POP3 authentication username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the POP3 endpoint settings.
    #[must_use]
    pub fn server(&self) -> &Pop3ServerConfig {
        &self.server
    }

    pub(crate) fn password(&self) -> Result<&str, Error> {
        self.credential.password_secret()
    }
}

impl fmt::Debug for Pop3AccountConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pop3AccountConfig")
            .field("email", &self.email)
            .field("username", &self.username)
            .field("credential", &self.credential)
            .field("server", &self.server)
            .finish()
    }
}

/// Builder for [`Pop3AccountConfig`].
#[derive(Debug, Clone)]
#[must_use]
pub struct Pop3AccountConfigBuilder {
    email: String,
    username: String,
    credentials: Option<Credentials>,
    server: Option<Pop3ServerConfig>,
}

impl Pop3AccountConfigBuilder {
    /// Uses a POP3 login name different from the email address.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = username.into();
        self
    }

    /// Sets password credentials for POP3 `USER`/`PASS` authentication.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Sets the POP3 server endpoint.
    pub fn server(mut self, server: Pop3ServerConfig) -> Self {
        self.server = Some(server);
        self
    }

    /// Validates and creates the POP3 account configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for missing fields, invalid endpoint settings, or an
    /// unsupported OAuth credential.
    pub fn build(self) -> Result<Pop3AccountConfig, Error> {
        require_text("email", &self.email)?;
        require_text("username", &self.username)?;
        let credential = self
            .credentials
            .ok_or_else(|| invalid("credentials are required"))?;
        credential.validate()?;
        credential.password_secret()?;
        let server = self
            .server
            .ok_or_else(|| invalid("POP3 server is required"))?;
        require_text("POP3 server host", &server.host)?;
        if server.port == 0 {
            return Err(invalid("POP3 server port must be greater than zero"));
        }
        duration_ms(server.timeout)?;
        Ok(Pop3AccountConfig {
            email: self.email,
            username: self.username,
            credential,
            server,
        })
    }
}

/// POP3 capabilities advertised by the server.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pop3Capabilities {
    /// Raw capability lines, excluding the terminating dot.
    pub entries: Vec<String>,
    /// The server advertises unique message identifiers.
    pub uidl: bool,
    /// The server advertises header/top-of-body retrieval.
    pub top: bool,
    /// The server advertises `USER`/`PASS` authentication.
    pub user: bool,
    /// The server advertises an `STLS` transport upgrade.
    pub starttls: bool,
}

/// POP3 mailbox message and octet totals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pop3MailboxStatus {
    /// Number of messages currently visible in this session.
    pub message_count: u32,
    /// Total RFC 1939 octet count for visible messages.
    pub total_octets: u64,
}

/// Metadata for one POP3 message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pop3MessageInfo {
    /// One-based session-relative POP3 message number.
    pub sequence_number: u32,
    /// Message size reported by `LIST`.
    pub octets: u64,
    /// Stable server identifier reported by `UIDL`, when supported.
    pub unique_id: Option<String>,
}

/// A POP3 message retrieved and parsed by rusted-mail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pop3Message {
    /// POP3 session metadata for the message.
    pub info: Pop3MessageInfo,
    /// Parsed RFC 5322/MIME content. `uid` equals the POP3 sequence number.
    pub body: MessageBody,
}

/// Owned authenticated POP3 session.
///
/// A timeout, cancelled call, oversized reply, or connection error leaves the
/// session unusable: later calls fail with [`Error::Network`] and pending
/// deletions are not committed. Connect again to continue.
pub struct Pop3Session {
    connection: Mutex<Option<crate::pop3::Pop3Connection>>,
}

impl fmt::Debug for Pop3Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pop3Session")
            .finish_non_exhaustive()
    }
}

impl Pop3Session {
    pub(super) async fn connect(account: Pop3AccountConfig) -> Result<Self, Error> {
        let connection = crate::pop3::Pop3Connection::connect(&account).await?;
        Ok(Self {
            connection: Mutex::new(Some(connection)),
        })
    }

    /// Returns capabilities advertised after transport setup.
    pub async fn capabilities(&self) -> Result<Pop3Capabilities, Error> {
        let guard = self.connection.lock().await;
        let connection = guard.as_ref().ok_or(Error::NotFound)?;
        Ok(connection.capabilities().clone())
    }

    /// Returns the current mailbox message count and total octets.
    pub async fn status(&self) -> Result<Pop3MailboxStatus, Error> {
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.status().await
    }

    /// Lists message numbers, sizes, and UIDL identifiers when supported.
    pub async fn list(&self) -> Result<Vec<Pop3MessageInfo>, Error> {
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.list().await
    }

    /// Retrieves and MIME-parses a message by its one-based POP3 number.
    pub async fn retrieve(
        &self,
        sequence_number: u32,
        options: BodyOptions,
    ) -> Result<Pop3Message, Error> {
        if sequence_number == 0 {
            return Err(invalid("POP3 sequence number must be greater than zero"));
        }
        let (raw, info) = {
            let mut guard = self.connection.lock().await;
            let connection = guard.as_mut().ok_or(Error::NotFound)?;
            let raw = connection.retrieve(sequence_number).await?;
            let info = connection.message_info(sequence_number).await?;
            (raw, info)
        };
        let options: crate::models::BodyOptions = serde_json::from_str(&to_json(&options)?)
            .map_err(|error| Error::Internal(format!("failed to decode body options: {error}")))?;
        let body = crate::mail::body_from_raw_with_options(sequence_number, &raw, &options);
        Ok(Pop3Message { info, body })
    }

    /// Retrieves the original RFC 5322 message bytes without parsing.
    pub async fn retrieve_raw(&self, sequence_number: u32) -> Result<Vec<u8>, Error> {
        if sequence_number == 0 {
            return Err(invalid("POP3 sequence number must be greater than zero"));
        }
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.retrieve(sequence_number).await
    }

    /// Marks a message for deletion when the session closes successfully.
    pub async fn delete(&self, sequence_number: u32) -> Result<(), Error> {
        if sequence_number == 0 {
            return Err(invalid("POP3 sequence number must be greater than zero"));
        }
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.delete(sequence_number).await
    }

    /// Clears all deletion marks made in this session.
    pub async fn reset(&self) -> Result<(), Error> {
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.reset().await
    }

    /// Verifies that the POP3 session is still responsive.
    pub async fn noop(&self) -> Result<(), Error> {
        let mut guard = self.connection.lock().await;
        let connection = guard.as_mut().ok_or(Error::NotFound)?;
        connection.noop().await
    }

    /// Sends `QUIT`, commits pending deletions, and closes the session.
    pub async fn close(self) -> Result<(), Error> {
        let mut guard = self.connection.lock().await;
        let Some(mut connection) = guard.take() else {
            return Ok(());
        };
        connection.quit().await
    }
}
