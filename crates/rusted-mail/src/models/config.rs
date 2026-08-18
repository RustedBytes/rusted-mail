//! Runtime, network, security, storage, and integration configuration.

use super::{
    CryptoRevocationMode, CryptoTrustDiscoveryMode, DEFAULT_ALLOWED_MAIL_PORTS,
    DEFAULT_LOCAL_SEARCH_LIMIT, DEFAULT_MAX_LOCAL_SEARCH_LIMIT, DEFAULT_MAX_LOCAL_UPSERT_MESSAGES,
    DEFAULT_MAX_OFFLINE_PAYLOAD_BYTES, DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_SUMMARY_PREVIEW_BYTES, Deserialize, default_attachment_chunk_length,
    default_cache_fetched_messages, default_discovery_source_enabled, default_max_attachment_bytes,
    default_timeout_ms, default_true, default_turso_cipher, default_turso_remote_cipher,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_attachment_bytes")]
    pub max_attachment_bytes: usize,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub local_store_path: Option<String>,
    #[serde(default)]
    pub local_store_backend: LocalStoreBackend,
    #[serde(default)]
    pub turso_store: Option<TursoStoreConfig>,
    #[serde(default = "default_cache_fetched_messages")]
    pub cache_fetched_messages: bool,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    #[serde(default)]
    pub fetch: FetchBehaviorConfig,
    #[serde(default)]
    pub sending: SendingConfig,
    #[serde(default)]
    pub crypto_defaults: CryptoDefaultsConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub auth: AuthConfig,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConfig {
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub request_timeout_ms: Option<u64>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub allow_private_network_targets: Option<bool>,
    #[serde(default)]
    pub private_network_allowlist: Vec<String>,
    #[serde(default)]
    pub ip_strategy: Option<IpStrategy>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpStrategy {
    System,
    Ipv4Only,
    Ipv6Only,
    Ipv4AndIpv6,
    Ipv6AndIpv4,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityConfig {
    #[serde(default)]
    pub allow_invalid_certificates_for_testing: bool,
    #[serde(default)]
    pub allow_private_network_targets: Option<bool>,
    #[serde(default)]
    pub private_network_allowlist: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub custom_trust_anchor_der_base64: Vec<String>,
    #[serde(default)]
    pub certificate_pins_sha256: Vec<String>,
    #[serde(default)]
    pub minimum_tls_version: Option<String>,
    #[serde(default)]
    pub sni_override: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageConfig {
    #[serde(default)]
    pub local_store_path: Option<String>,
    #[serde(default)]
    pub local_store_backend: Option<LocalStoreBackend>,
    #[serde(default)]
    pub turso_store: Option<TursoStoreConfig>,
    #[serde(default)]
    pub cache_fetched_messages: Option<bool>,
    #[serde(default)]
    pub cache_raw_messages: Option<bool>,
    #[serde(default)]
    pub max_cache_bytes: Option<usize>,
    #[serde(default)]
    pub attachment_cache_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitsConfig {
    #[serde(default)]
    pub max_attachment_bytes: Option<usize>,
    #[serde(default)]
    pub max_message_bytes: Option<usize>,
    #[serde(default)]
    pub max_request_bytes: Option<usize>,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub max_fetch_limit: Option<usize>,
    #[serde(default)]
    pub max_attachment_chunk_bytes: Option<usize>,
    #[serde(default)]
    pub max_offline_replay_operations: Option<usize>,
    #[serde(default)]
    pub max_concurrent_operations: Option<usize>,
    #[serde(default)]
    pub max_sessions: Option<usize>,
    #[serde(default)]
    pub max_local_upsert_messages: Option<usize>,
    #[serde(default)]
    pub default_local_search_limit: Option<usize>,
    #[serde(default)]
    pub max_local_search_limit: Option<usize>,
    #[serde(default)]
    pub max_offline_payload_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryConfig {
    #[serde(default = "default_discovery_source_enabled")]
    pub built_in_presets: bool,
    #[serde(default = "default_discovery_source_enabled")]
    pub thunderbird_autoconfig: bool,
    #[serde(default = "default_discovery_source_enabled")]
    pub thunderbird_ispdb: bool,
    #[serde(default = "default_discovery_source_enabled")]
    pub dns_srv: bool,
    #[serde(default = "default_discovery_source_enabled")]
    pub host_probe: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_autoconfig_bytes: Option<usize>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            built_in_presets: true,
            thunderbird_autoconfig: true,
            thunderbird_ispdb: true,
            dns_srv: true,
            host_probe: true,
            timeout_ms: None,
            max_autoconfig_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchBehaviorConfig {
    #[serde(default)]
    pub default_mailbox: Option<String>,
    #[serde(default)]
    pub include_raw_by_default: Option<bool>,
    #[serde(default)]
    pub include_preview_by_default: Option<bool>,
    #[serde(default)]
    pub mark_seen_by_default: Option<bool>,
    #[serde(default)]
    pub attachment_chunk_bytes: Option<usize>,
    #[serde(default)]
    pub summary_preview_strategy: Option<SummaryPreviewStrategy>,
    #[serde(default)]
    pub summary_preview_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SummaryPreviewStrategy {
    Bounded,
    FullBody,
    HeaderOnly,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendingConfig {
    #[serde(default)]
    pub allowed_smtp_auth_mechanisms: Vec<SmtpAuthMechanism>,
    #[serde(default)]
    pub allow_password_auth: Option<bool>,
    #[serde(default)]
    pub allow_oauth: Option<bool>,
    #[serde(default)]
    pub default_save_to_sent: Option<bool>,
    #[serde(default)]
    pub allow_attachment_paths: Option<bool>,
    #[serde(default)]
    pub attachment_root: Option<String>,
    #[serde(default)]
    pub max_total_message_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SmtpAuthMechanism {
    Plain,
    Login,
    Xoauth2,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoDefaultsConfig {
    #[serde(default)]
    pub require_signed: Option<bool>,
    #[serde(default)]
    pub require_valid_signature: Option<bool>,
    #[serde(default)]
    pub require_trusted_signer: Option<bool>,
    #[serde(default)]
    pub tofu: Option<CryptoTrustDiscoveryMode>,
    #[serde(default)]
    pub autocrypt: Option<CryptoTrustDiscoveryMode>,
    #[serde(default)]
    pub wkd: Option<CryptoTrustDiscoveryMode>,
    #[serde(default)]
    pub os_ca_import: Option<CryptoTrustDiscoveryMode>,
    #[serde(default)]
    pub revocation: Option<CryptoRevocationMode>,
    #[serde(default)]
    pub network_timeout_ms: Option<u64>,
    #[serde(default)]
    pub cache_ttl_ms: Option<u64>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoggingConfig {
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub max_log_payload_bytes: Option<usize>,
    #[serde(default)]
    pub network_trace: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthConfig {
    #[serde(default)]
    pub oauth_refresh_timeout_ms: Option<u64>,
    #[serde(default)]
    pub allow_password_auth: Option<bool>,
    #[serde(default)]
    pub allow_oauth: Option<bool>,
}

impl RuntimeConfig {
    #[must_use]
    pub fn effective_log_level(&self) -> Option<&str> {
        self.logging
            .log_level
            .as_deref()
            .or(self.log_level.as_deref())
    }

    #[must_use]
    pub fn effective_dns_servers(&self) -> &[String] {
        if self.network.dns_servers.is_empty() {
            &self.dns_servers
        } else {
            &self.network.dns_servers
        }
    }

    #[must_use]
    pub fn effective_timeout_ms(&self) -> u64 {
        self.network.timeout_ms.unwrap_or(self.timeout_ms)
    }

    #[must_use]
    pub fn effective_ip_strategy(&self) -> IpStrategy {
        self.network.ip_strategy.unwrap_or(IpStrategy::System)
    }

    #[must_use]
    pub fn effective_max_attachment_bytes(&self) -> usize {
        self.limits
            .max_attachment_bytes
            .unwrap_or(self.max_attachment_bytes)
    }

    #[must_use]
    pub fn effective_cache_fetched_messages(&self) -> bool {
        self.storage
            .cache_fetched_messages
            .unwrap_or(self.cache_fetched_messages)
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn effective_cache_raw_messages(&self) -> bool {
        self.storage.cache_raw_messages.unwrap_or(true)
    }

    #[must_use]
    pub fn effective_local_store_path(&self) -> Option<&str> {
        self.storage
            .local_store_path
            .as_deref()
            .or(self.local_store_path.as_deref())
    }

    #[must_use]
    pub fn effective_local_store_backend(&self) -> LocalStoreBackend {
        self.storage
            .local_store_backend
            .unwrap_or(self.local_store_backend)
    }

    #[must_use]
    pub fn effective_turso_store(&self) -> Option<&TursoStoreConfig> {
        self.storage
            .turso_store
            .as_ref()
            .or(self.turso_store.as_ref())
    }

    pub fn effective_attachment_chunk_bytes(&self) -> usize {
        self.fetch
            .attachment_chunk_bytes
            .or(self.limits.max_attachment_chunk_bytes)
            .unwrap_or_else(default_attachment_chunk_length)
    }

    #[must_use]
    pub fn effective_summary_preview_bytes(&self) -> usize {
        self.fetch
            .summary_preview_bytes
            .unwrap_or(DEFAULT_SUMMARY_PREVIEW_BYTES)
    }

    #[must_use]
    pub fn effective_max_message_bytes(&self) -> Option<usize> {
        self.sending
            .max_total_message_bytes
            .or(self.limits.max_message_bytes)
    }

    #[must_use]
    pub fn effective_max_request_bytes(&self) -> usize {
        self.limits
            .max_request_bytes
            .unwrap_or(DEFAULT_MAX_REQUEST_BYTES)
    }

    #[must_use]
    pub fn effective_max_response_bytes(&self) -> usize {
        self.limits
            .max_response_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
    }

    #[must_use]
    pub fn effective_max_local_upsert_messages(&self) -> usize {
        self.limits
            .max_local_upsert_messages
            .unwrap_or(DEFAULT_MAX_LOCAL_UPSERT_MESSAGES)
    }

    #[must_use]
    pub fn effective_default_local_search_limit(&self) -> usize {
        self.limits
            .default_local_search_limit
            .unwrap_or(DEFAULT_LOCAL_SEARCH_LIMIT)
    }

    #[must_use]
    pub fn effective_max_local_search_limit(&self) -> usize {
        self.limits
            .max_local_search_limit
            .unwrap_or(DEFAULT_MAX_LOCAL_SEARCH_LIMIT)
    }

    #[must_use]
    pub fn effective_max_offline_payload_bytes(&self) -> usize {
        self.limits
            .max_offline_payload_bytes
            .unwrap_or(DEFAULT_MAX_OFFLINE_PAYLOAD_BYTES)
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn effective_allow_private_network_targets(&self) -> bool {
        self.security
            .allow_private_network_targets
            .or(self.network.allow_private_network_targets)
            .unwrap_or(false)
    }

    pub fn effective_private_network_allowlist(&self) -> Vec<&str> {
        self.security
            .private_network_allowlist
            .iter()
            .chain(self.network.private_network_allowlist.iter())
            .map(String::as_str)
            .collect()
    }

    #[must_use]
    pub fn effective_allowed_ports(&self) -> Vec<u16> {
        if !self.security.allowed_ports.is_empty() {
            self.security.allowed_ports.clone()
        } else if !self.network.allowed_ports.is_empty() {
            self.network.allowed_ports.clone()
        } else {
            DEFAULT_ALLOWED_MAIL_PORTS.to_vec()
        }
    }

    #[must_use]
    pub fn password_auth_allowed(&self) -> bool {
        self.sending
            .allow_password_auth
            .or(self.auth.allow_password_auth)
            .unwrap_or(true)
    }

    #[must_use]
    pub fn oauth_allowed(&self) -> bool {
        self.sending
            .allow_oauth
            .or(self.auth.allow_oauth)
            .unwrap_or(true)
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            timeout_ms: default_timeout_ms(),
            max_attachment_bytes: default_max_attachment_bytes(),
            log_level: None,
            dns_servers: Vec::new(),
            local_store_path: None,
            local_store_backend: LocalStoreBackend::Json,
            turso_store: None,
            cache_fetched_messages: true,
            network: NetworkConfig::default(),
            security: SecurityConfig::default(),
            storage: StorageConfig::default(),
            limits: LimitsConfig::default(),
            discovery: DiscoveryConfig::default(),
            fetch: FetchBehaviorConfig::default(),
            sending: SendingConfig::default(),
            crypto_defaults: CryptoDefaultsConfig::default(),
            logging: LoggingConfig::default(),
            auth: AuthConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[derive(Default)]
pub enum LocalStoreBackend {
    #[default]
    Json,
    TursoEncrypted,
    TursoCloudSync,
    TursoCloudRemote,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TursoStoreConfig {
    pub path: Option<String>,
    pub hex_key: Option<String>,
    #[serde(default = "default_turso_cipher")]
    pub cipher: String,
    pub cloud: Option<TursoCloudConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(not(feature = "turso-native-sync"), allow(dead_code))]
#[serde(rename_all = "camelCase")]
pub struct TursoCloudConfig {
    pub remote_url: String,
    pub auth_token: String,
    pub remote_encryption_key_base64: Option<String>,
    #[serde(default = "default_turso_remote_cipher")]
    pub remote_encryption_cipher: String,
    #[serde(default = "default_true")]
    pub bootstrap_if_empty: bool,
}
