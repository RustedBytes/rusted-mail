//! Engine construction, runtime defaults, connection, and provider discovery.

use super::{
    AccountConfig, Duration, Error, ImapSession, JmapAccountConfig, JmapSession, Pop3AccountConfig,
    Pop3Session, ProviderDiscovery, Serialize, duration_ms, invalid, to_json,
};
use base64::Engine as _;

/// A configured entry point for protocol sessions and provider discovery.
///
/// The value is inexpensive to clone. The current storage and network policy
/// is process-wide so applications should normally construct one engine.
#[derive(Debug, Clone, Default)]
pub struct MailEngine {
    _private: (),
}

impl MailEngine {
    /// Creates an engine using the default runtime configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a builder for process-wide runtime settings.
    pub fn builder() -> MailEngineBuilder {
        MailEngineBuilder::default()
    }

    /// Connects to an IMAP account and returns an owned session handle.
    ///
    /// # Errors
    ///
    /// Returns an error when the account cannot be serialized or the IMAP
    /// connection and authentication sequence fails.
    pub async fn connect_imap(&self, account: AccountConfig) -> Result<ImapSession, Error> {
        let response = crate::session::open_session(to_json(&account)?).await?;
        Ok(ImapSession {
            id: response.session_id,
            closed: false,
        })
    }

    /// Connects to a JMAP account and returns an owned session handle.
    ///
    /// # Errors
    ///
    /// Returns an error when the account cannot be serialized or JMAP session
    /// discovery and authentication fails.
    pub async fn connect_jmap(&self, account: JmapAccountConfig) -> Result<JmapSession, Error> {
        let response = crate::jmap::jmap_open_session(to_json(&account)?).await?;
        Ok(JmapSession {
            id: response.session_id,
            default_account_id: response.default_account_id,
            closed: false,
        })
    }

    /// Connects and authenticates to a POP3 mailbox.
    ///
    /// # Errors
    ///
    /// Returns an error when the target violates runtime network policy, the
    /// TLS negotiation fails, or the server rejects the credentials.
    pub async fn connect_pop3(&self, account: Pop3AccountConfig) -> Result<Pop3Session, Error> {
        Pop3Session::connect(account).await
    }

    /// Discovers likely IMAP and SMTP settings for an email address or domain.
    ///
    /// # Errors
    ///
    /// Returns an error when the input is invalid or provider discovery cannot
    /// obtain a usable configuration.
    pub async fn discover(
        &self,
        email_or_domain: impl Into<String>,
    ) -> Result<ProviderDiscovery, Error> {
        crate::provider_autodiscovery::autodiscover_provider(email_or_domain.into())
            .await
            .map(ProviderDiscovery::from)
    }
}

/// Builder for [`MailEngine`] runtime settings.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct MailEngineBuilder {
    timeout: Option<Duration>,
    max_attachment_bytes: Option<usize>,
    log_level: Option<String>,
    private_network_allowlist: Vec<String>,
    allowed_ports: Vec<u16>,
    custom_trust_anchor_der_base64: Vec<String>,
}

impl MailEngineBuilder {
    /// Sets the default timeout for network operations.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets the largest attachment accepted by fetch and send operations.
    pub fn max_attachment_bytes(mut self, bytes: usize) -> Self {
        self.max_attachment_bytes = Some(bytes);
        self
    }

    /// Sets a tracing filter or a plain level such as `"info"` or `"debug"`.
    pub fn log_level(mut self, level: impl Into<String>) -> Self {
        self.log_level = Some(level.into());
        self
    }

    /// Allows one exact private or local hostname/IP network target.
    ///
    /// This is intended for explicitly trusted enterprise or test endpoints.
    /// Hostnames are matched exactly; schemes, paths, ports, and wildcards are
    /// rejected during [`build`](Self::build).
    pub fn allow_private_network_target(mut self, host: impl Into<String>) -> Self {
        self.private_network_allowlist.push(host.into());
        self
    }

    /// Adds a permitted mail-server port, replacing the default port set when
    /// at least one custom port is supplied.
    pub fn allow_port(mut self, port: u16) -> Self {
        self.allowed_ports.push(port);
        self
    }

    /// Adds a DER-encoded root certificate trusted by HTTPS, IMAP, SMTP, and
    /// POP3 TLS connections.
    ///
    /// This is useful for private mail infrastructure and deterministic test
    /// servers. Normal hostname verification remains enabled.
    pub fn add_trusted_root_certificate_der(mut self, certificate: impl AsRef<[u8]>) -> Self {
        self.custom_trust_anchor_der_base64
            .push(base64::engine::general_purpose::STANDARD.encode(certificate.as_ref()));
        self
    }

    /// Validates and installs the runtime settings.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`](crate::Error::InvalidRequest) for zero
    /// limits or an unrepresentable timeout, and propagates serialization and
    /// runtime configuration errors.
    pub async fn build(self) -> Result<MailEngine, Error> {
        if self.timeout == Some(Duration::ZERO) {
            return Err(invalid("timeout must be greater than zero"));
        }
        if self.max_attachment_bytes == Some(0) {
            return Err(invalid("max_attachment_bytes must be greater than zero"));
        }
        if self.allowed_ports.contains(&0) {
            return Err(invalid("allowed ports must be greater than zero"));
        }
        let network = if self.private_network_allowlist.is_empty() && self.allowed_ports.is_empty()
        {
            None
        } else {
            Some(EngineNetworkConfig {
                private_network_allowlist: self.private_network_allowlist,
                allowed_ports: self.allowed_ports,
            })
        };
        let config = EngineConfig {
            timeout_ms: self.timeout.map(duration_ms).transpose()?,
            max_attachment_bytes: self.max_attachment_bytes,
            log_level: self.log_level,
            network,
            security: (!self.custom_trust_anchor_der_base64.is_empty()).then_some(
                EngineSecurityConfig {
                    custom_trust_anchor_der_base64: self.custom_trust_anchor_der_base64,
                },
            ),
        };
        crate::session::set_runtime_config(to_json(&config)?).await?;
        Ok(MailEngine::new())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EngineConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_attachment_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<EngineNetworkConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<EngineSecurityConfig>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EngineNetworkConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    private_network_allowlist: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allowed_ports: Vec<u16>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EngineSecurityConfig {
    custom_trust_anchor_der_base64: Vec<String>,
}
