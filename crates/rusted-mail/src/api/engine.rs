//! Engine construction, runtime defaults, connection, and provider discovery.

use super::{
    AccountConfig, Duration, Error, ImapSession, JmapAccountConfig, JmapSession, ProviderDiscovery,
    Serialize, duration_ms, invalid, to_json,
};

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
        let config = EngineConfig {
            timeout_ms: self.timeout.map(duration_ms).transpose()?,
            max_attachment_bytes: self.max_attachment_bytes,
            log_level: self.log_level,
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
}
