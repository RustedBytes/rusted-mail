//! Credentials, server settings, provider discovery, and account builders.

use super::{
    Deserialize, Duration, Error, Serialize, discovered_server, duration_ms, fmt, invalid,
    require_text, validate_server,
};

/// Authentication material for a mail account.
///
/// Debug formatting always redacts the secret value.
#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Credentials {
    /// Username/password authentication.
    Password {
        /// Password or application-specific password.
        secret: String,
    },
    /// OAuth bearer-token authentication.
    OAuth {
        /// Current OAuth access token.
        #[serde(rename = "accessToken")]
        access_token: String,
    },
}

impl Credentials {
    /// Creates password credentials.
    #[must_use]
    pub fn password(secret: impl Into<String>) -> Self {
        Self::Password {
            secret: secret.into(),
        }
    }

    /// Creates OAuth bearer-token credentials.
    #[must_use]
    pub fn oauth(access_token: impl Into<String>) -> Self {
        Self::OAuth {
            access_token: access_token.into(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Password { secret } => require_text("password", secret),
            Self::OAuth { access_token } => require_text("OAuth access token", access_token),
        }
    }

    pub(crate) fn password_secret(&self) -> Result<&str, Error> {
        match self {
            Self::Password { secret } => Ok(secret),
            Self::OAuth { .. } => Err(Error::UnsupportedAuth(
                "POP3 currently supports USER/PASS password authentication".to_string(),
            )),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { .. } => formatter.write_str("Password { secret: [REDACTED] }"),
            Self::OAuth { .. } => formatter.write_str("OAuth { access_token: [REDACTED] }"),
        }
    }
}

/// TLS behavior for an IMAP or SMTP server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TlsMode {
    /// Establish TLS immediately after connecting.
    Tls,
    /// Connect in plaintext and upgrade with STARTTLS.
    StartTls,
}

/// Connection settings for an IMAP or SMTP server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) tls: TlsMode,
    pub(super) timeout_ms: u64,
}

impl ServerConfig {
    /// Creates an implicit-TLS server configuration.
    #[must_use]
    pub fn tls(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port, TlsMode::Tls)
    }

    /// Creates a STARTTLS server configuration.
    #[must_use]
    pub fn start_tls(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port, TlsMode::StartTls)
    }

    /// Creates a server configuration with an explicit TLS mode.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16, tls: TlsMode) -> Self {
        Self {
            host: host.into(),
            port,
            tls,
            timeout_ms: 30_000,
        }
    }

    /// Overrides the server-specific connection timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`](crate::Error::InvalidRequest) when the
    /// duration is zero or cannot be represented in milliseconds.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        self.timeout_ms = duration_ms(timeout)?;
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

    /// Returns the configured TLS behavior.
    #[must_use]
    pub fn tls_mode(&self) -> TlsMode {
        self.tls
    }

    /// Returns the server-specific timeout.
    #[must_use]
    pub fn connection_timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }
}

/// Source that produced an automatically discovered provider configuration.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ProviderDiscoverySource {
    /// A provider definition bundled with the crate.
    BuiltInPreset,
    /// The provider's Thunderbird autoconfiguration endpoint.
    ThunderbirdAutoconfig,
    /// Mozilla's ISP database.
    ThunderbirdIspdb,
    /// DNS SRV records.
    DnsSrv,
    /// Probing conventional public mail hostnames.
    HostProbe,
}

/// IMAP and SMTP settings discovered for an email address or domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderDiscovery {
    /// Human-readable provider identifier.
    pub provider: String,
    /// Domains associated with the provider.
    pub domains: Vec<String>,
    /// Discovered IMAP endpoint.
    pub imap: ServerConfig,
    /// Discovered SMTP endpoint.
    pub smtp: ServerConfig,
    /// Provider-specific authentication guidance.
    pub auth_notes: String,
    /// Mechanism that produced this result.
    pub source: ProviderDiscoverySource,
}

impl From<crate::models::ProviderDiscovery> for ProviderDiscovery {
    fn from(value: crate::models::ProviderDiscovery) -> Self {
        Self {
            provider: value.provider,
            domains: value.domains,
            imap: discovered_server(value.imap),
            smtp: discovered_server(value.smtp),
            auth_notes: value.auth_notes,
            source: match value.source {
                crate::models::ProviderDiscoverySource::BuiltInPreset => {
                    ProviderDiscoverySource::BuiltInPreset
                }
                crate::models::ProviderDiscoverySource::ThunderbirdAutoconfig => {
                    ProviderDiscoverySource::ThunderbirdAutoconfig
                }
                crate::models::ProviderDiscoverySource::ThunderbirdIspdb => {
                    ProviderDiscoverySource::ThunderbirdIspdb
                }
                crate::models::ProviderDiscoverySource::DnsSrv => ProviderDiscoverySource::DnsSrv,
                crate::models::ProviderDiscoverySource::HostProbe => {
                    ProviderDiscoverySource::HostProbe
                }
            },
        }
    }
}

/// Typed IMAP/SMTP account configuration.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountConfig {
    email: String,
    username: String,
    credential: Credentials,
    imap: ServerConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    smtp: Option<ServerConfig>,
}

impl AccountConfig {
    /// Starts an account builder. The username initially matches the email.
    pub fn builder(email: impl Into<String>) -> AccountConfigBuilder {
        let email = email.into();
        AccountConfigBuilder {
            username: email.clone(),
            email,
            credentials: None,
            imap: None,
            smtp: None,
        }
    }

    /// Returns the account email address.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Returns the authentication username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the IMAP server settings.
    #[must_use]
    pub fn imap(&self) -> &ServerConfig {
        &self.imap
    }

    /// Returns the SMTP server settings, if sending is configured.
    #[must_use]
    pub fn smtp(&self) -> Option<&ServerConfig> {
        self.smtp.as_ref()
    }
}

impl fmt::Debug for AccountConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountConfig")
            .field("email", &self.email)
            .field("username", &self.username)
            .field("credential", &self.credential)
            .field("imap", &self.imap)
            .field("smtp", &self.smtp)
            .finish()
    }
}

/// Builder for [`AccountConfig`].
#[derive(Debug, Clone)]
#[must_use]
pub struct AccountConfigBuilder {
    email: String,
    username: String,
    credentials: Option<Credentials>,
    imap: Option<ServerConfig>,
    smtp: Option<ServerConfig>,
}

impl AccountConfigBuilder {
    /// Uses a login name different from the account email address.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = username.into();
        self
    }

    /// Sets the account credentials.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Sets the required IMAP server.
    pub fn imap(mut self, server: ServerConfig) -> Self {
        self.imap = Some(server);
        self
    }

    /// Sets the optional SMTP server used for outgoing mail.
    pub fn smtp(mut self, server: ServerConfig) -> Self {
        self.smtp = Some(server);
        self
    }

    /// Validates and creates the account configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`](crate::Error::InvalidRequest) when a
    /// required value is missing or a server or credential is invalid.
    pub fn build(self) -> Result<AccountConfig, Error> {
        require_text("email", &self.email)?;
        require_text("username", &self.username)?;
        let credential = self
            .credentials
            .ok_or_else(|| invalid("credentials are required"))?;
        credential.validate()?;
        let imap = self
            .imap
            .ok_or_else(|| invalid("IMAP server is required"))?;
        validate_server(&imap)?;
        if let Some(smtp) = &self.smtp {
            validate_server(smtp)?;
        }
        Ok(AccountConfig {
            email: self.email,
            username: self.username,
            credential,
            imap,
            smtp: self.smtp,
        })
    }
}

/// Configuration for opening a JMAP session.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapAccountConfig {
    url: String,
    credential: Credentials,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    timeout_ms: u64,
    accept_invalid_certs: bool,
    trusted_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_account_id: Option<String>,
}

impl JmapAccountConfig {
    /// Starts a JMAP account builder.
    ///
    /// `url` is a server base URL, to which `/.well-known/jmap` is appended, or
    /// the URL of the session resource itself.
    pub fn builder(url: impl Into<String>) -> JmapAccountConfigBuilder {
        JmapAccountConfigBuilder {
            url: url.into(),
            credentials: None,
            username: None,
            timeout: Duration::from_secs(30),
            trusted_hosts: Vec::new(),
            default_account_id: None,
        }
    }
}

impl fmt::Debug for JmapAccountConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JmapAccountConfig")
            .field("url", &self.url)
            .field("credential", &self.credential)
            .field("username", &self.username)
            .field("timeout_ms", &self.timeout_ms)
            .field("accept_invalid_certs", &self.accept_invalid_certs)
            .field("trusted_hosts", &self.trusted_hosts)
            .field("default_account_id", &self.default_account_id)
            .finish()
    }
}

/// Builder for [`JmapAccountConfig`].
#[derive(Debug, Clone)]
#[must_use]
pub struct JmapAccountConfigBuilder {
    url: String,
    credentials: Option<Credentials>,
    username: Option<String>,
    timeout: Duration,
    trusted_hosts: Vec<String>,
    default_account_id: Option<String>,
}

impl JmapAccountConfigBuilder {
    /// Sets credentials for the JMAP account.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Sets the username required by basic authentication.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Sets the JMAP request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Allows session discovery to redirect to another host, which then receives
    /// the account credentials. Same-origin redirects are always followed.
    pub fn trusted_host(mut self, host: impl Into<String>) -> Self {
        self.trusted_hosts.push(host.into());
        self
    }

    /// Overrides the server's default JMAP account identifier.
    pub fn default_account_id(mut self, id: impl Into<String>) -> Self {
        self.default_account_id = Some(id.into());
        self
    }

    /// Validates and creates the JMAP account configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`](crate::Error::InvalidRequest) when the
    /// URL, credentials, username, or timeout is invalid.
    pub fn build(self) -> Result<JmapAccountConfig, Error> {
        require_text("url", &self.url)?;
        let credential = self
            .credentials
            .ok_or_else(|| invalid("credentials are required"))?;
        credential.validate()?;
        if matches!(credential, Credentials::Password { .. }) && self.username.is_none() {
            return Err(invalid(
                "username is required for JMAP password authentication",
            ));
        }
        Ok(JmapAccountConfig {
            url: self.url,
            credential,
            username: self.username,
            timeout_ms: duration_ms(self.timeout)?,
            accept_invalid_certs: false,
            trusted_hosts: self.trusted_hosts,
            default_account_id: self.default_account_id,
        })
    }
}
