//! Runtime configuration parsing, validation, and installation.

use super::*;

#[must_use]
pub fn runtime_config() -> &'static Mutex<RuntimeConfig> {
    static CONFIG: std::sync::LazyLock<Mutex<RuntimeConfig>> =
        std::sync::LazyLock::new(|| Mutex::new(RuntimeConfig::default()));
    &CONFIG
}

pub async fn set_runtime_config(config_json: String) -> Result<Value, MailJniError> {
    if config_json.trim().is_empty() {
        return Ok(json!({}));
    }
    android_debug_log("runtime config update started");
    info!(
        config_bytes = config_json.len(),
        "runtime config update started"
    );
    let config: RuntimeConfig = serde_json::from_str(&config_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    android_debug_log("runtime config parsed");
    info!("runtime config parsed");
    validate_runtime_config(&config)?;
    android_debug_log("runtime config validated");
    info!("runtime config validated");
    init_tracing(config.effective_log_level());
    android_debug_log("runtime tracing initialized");
    info!("runtime tracing initialized");
    configure_local_store(&config).await?;
    android_debug_log("runtime local store configured");
    info!("runtime local store configured");
    set_max_request_bytes(config.effective_max_request_bytes());
    set_max_response_bytes(config.effective_max_response_bytes());
    info!(
        timeout_ms = config.effective_timeout_ms(),
        max_attachment_bytes = config.effective_max_attachment_bytes(),
        log_level = config.effective_log_level().unwrap_or("default"),
        dns_server_count = config.effective_dns_servers().len(),
        local_store_configured = config.effective_local_store_path().is_some()
            || config.effective_turso_store().is_some(),
        local_store_backend = ?config.effective_local_store_backend(),
        cache_fetched_messages = config.effective_cache_fetched_messages(),
        "runtime config updated"
    );
    android_debug_log("runtime config storing global config");
    *runtime_config().lock().await = config;
    android_debug_log("runtime config update completed");
    Ok(json!({}))
}

fn validate_runtime_config(config: &RuntimeConfig) -> Result<(), MailJniError> {
    validate_runtime_required_limits(config)?;
    validate_runtime_positive_values(config)?;
    validate_runtime_ports(config)?;
    validate_runtime_strings(config)?;
    validate_runtime_http_builder(config)?;
    Ok(())
}

fn validate_runtime_required_limits(config: &RuntimeConfig) -> Result<(), MailJniError> {
    if config.effective_timeout_ms() == 0 {
        return Err(MailJniError::InvalidRequest(
            "timeoutMs must be greater than zero".to_string(),
        ));
    }
    if config.effective_max_attachment_bytes() == 0 {
        return Err(MailJniError::InvalidRequest(
            "maxAttachmentBytes must be greater than zero".to_string(),
        ));
    }
    if config.effective_default_local_search_limit() > config.effective_max_local_search_limit() {
        return Err(MailJniError::InvalidRequest(
            "limits.defaultLocalSearchLimit must be less than or equal to limits.maxLocalSearchLimit"
                .to_string(),
        ));
    }
    validate_dns_servers(config.effective_dns_servers())?;
    Ok(())
}

fn validate_runtime_positive_values(config: &RuntimeConfig) -> Result<(), MailJniError> {
    for (name, value) in runtime_positive_u64_fields(config) {
        validate_positive_u64(name, value)?;
    }
    for (name, value) in runtime_positive_usize_fields(config) {
        validate_positive_usize(name, value)?;
    }
    Ok(())
}

fn runtime_positive_u64_fields(config: &RuntimeConfig) -> [(&'static str, Option<u64>); 7] {
    [
        (
            "network.connectTimeoutMs",
            config.network.connect_timeout_ms,
        ),
        (
            "network.requestTimeoutMs",
            config.network.request_timeout_ms,
        ),
        ("network.timeoutMs", config.network.timeout_ms),
        ("discovery.timeoutMs", config.discovery.timeout_ms),
        (
            "auth.oauthRefreshTimeoutMs",
            config.auth.oauth_refresh_timeout_ms,
        ),
        (
            "cryptoDefaults.networkTimeoutMs",
            config.crypto_defaults.network_timeout_ms,
        ),
        (
            "cryptoDefaults.cacheTtlMs",
            config.crypto_defaults.cache_ttl_ms,
        ),
    ]
}

fn runtime_positive_usize_fields(config: &RuntimeConfig) -> [(&'static str, Option<usize>); 19] {
    [
        (
            "discovery.maxAutoconfigBytes",
            config.discovery.max_autoconfig_bytes,
        ),
        ("limits.maxMessageBytes", config.limits.max_message_bytes),
        ("limits.maxRequestBytes", config.limits.max_request_bytes),
        ("limits.maxResponseBytes", config.limits.max_response_bytes),
        ("limits.maxFetchLimit", config.limits.max_fetch_limit),
        (
            "limits.maxAttachmentChunkBytes",
            config.limits.max_attachment_chunk_bytes,
        ),
        (
            "limits.maxOfflineReplayOperations",
            config.limits.max_offline_replay_operations,
        ),
        (
            "limits.maxConcurrentOperations",
            config.limits.max_concurrent_operations,
        ),
        ("limits.maxSessions", config.limits.max_sessions),
        (
            "limits.maxLocalUpsertMessages",
            config.limits.max_local_upsert_messages,
        ),
        (
            "limits.defaultLocalSearchLimit",
            config.limits.default_local_search_limit,
        ),
        (
            "limits.maxLocalSearchLimit",
            config.limits.max_local_search_limit,
        ),
        (
            "limits.maxOfflinePayloadBytes",
            config.limits.max_offline_payload_bytes,
        ),
        ("storage.maxCacheBytes", config.storage.max_cache_bytes),
        (
            "storage.attachmentCacheBytes",
            config.storage.attachment_cache_bytes,
        ),
        (
            "fetch.attachmentChunkBytes",
            config.fetch.attachment_chunk_bytes,
        ),
        (
            "fetch.summaryPreviewBytes",
            config.fetch.summary_preview_bytes,
        ),
        (
            "sending.maxTotalMessageBytes",
            config.sending.max_total_message_bytes,
        ),
        (
            "logging.maxLogPayloadBytes",
            config.logging.max_log_payload_bytes,
        ),
    ]
}

fn validate_runtime_ports(config: &RuntimeConfig) -> Result<(), MailJniError> {
    validate_allowed_ports("network.allowedPorts", &config.network.allowed_ports)?;
    validate_allowed_ports("security.allowedPorts", &config.security.allowed_ports)?;
    Ok(())
}

fn validate_runtime_strings(config: &RuntimeConfig) -> Result<(), MailJniError> {
    if let Some(level) = config.effective_log_level() {
        validate_non_empty_clean("logLevel", level)?;
    }
    if let Some(user_agent) = config.network.user_agent.as_deref() {
        validate_non_empty_clean("network.userAgent", user_agent)?;
        reqwest::header::HeaderValue::from_str(user_agent).map_err(|error| {
            MailJniError::InvalidRequest(format!("network.userAgent is invalid: {error}"))
        })?;
    }
    if let Some(proxy_url) = config.network.proxy_url.as_deref() {
        validate_non_empty_clean("network.proxyUrl", proxy_url)?;
    }
    validate_minimum_tls_version(config.security.minimum_tls_version.as_deref())?;
    if let Some(sni_override) = config.security.sni_override.as_deref() {
        validate_non_empty_clean("security.sniOverride", sni_override)?;
    }
    if let Some(root) = config.sending.attachment_root.as_deref() {
        validate_non_empty_clean("sending.attachmentRoot", root)?;
    }
    validate_private_network_allowlist(
        "network.privateNetworkAllowlist",
        &config.network.private_network_allowlist,
    )?;
    validate_private_network_allowlist(
        "security.privateNetworkAllowlist",
        &config.security.private_network_allowlist,
    )?;
    Ok(())
}

fn validate_minimum_tls_version(value: Option<&str>) -> Result<(), MailJniError> {
    if value.is_some_and(|version| !matches!(version, "TLS1_2" | "TLS1_3" | "tls1.2" | "tls1.3")) {
        return Err(MailJniError::InvalidRequest(
            "security.minimumTlsVersion must be TLS1_2 or TLS1_3".to_string(),
        ));
    }
    Ok(())
}

fn validate_runtime_http_builder(config: &RuntimeConfig) -> Result<(), MailJniError> {
    if let Some(proxy_url) = config.network.proxy_url.as_deref() {
        reqwest::Proxy::all(proxy_url.trim())
            .map_err(|error| MailJniError::InvalidRequest(error.to_string()))?;
    }
    let trust_anchors = decode_custom_trust_anchors(config)?;
    for der in &trust_anchors {
        reqwest::Certificate::from_der(der).map_err(|error| {
            MailJniError::InvalidRequest(format!(
                "customTrustAnchorDerBase64 contains an invalid DER certificate: {error}"
            ))
        })?;
    }
    if !trust_anchors.is_empty() {
        crate::internal_imap::tls::tls_connector_with_additional_roots(&trust_anchors).map_err(
            |error| {
                MailJniError::InvalidRequest(format!(
                    "customTrustAnchorDerBase64 contains an invalid DER certificate: {error}"
                ))
            },
        )?;
    }
    Ok(())
}

pub(crate) fn decode_custom_trust_anchors(
    config: &RuntimeConfig,
) -> Result<Vec<Vec<u8>>, MailJniError> {
    config
        .security
        .custom_trust_anchor_der_base64
        .iter()
        .map(|anchor| {
            base64::engine::general_purpose::STANDARD
                .decode(anchor.trim())
                .map_err(|error| {
                    MailJniError::InvalidRequest(format!(
                        "customTrustAnchorDerBase64 contains invalid base64: {error}"
                    ))
                })
        })
        .collect()
}

fn validate_positive_u64(name: &str, value: Option<u64>) -> Result<(), MailJniError> {
    if value == Some(0) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must be greater than zero"
        )));
    }
    Ok(())
}

fn validate_positive_usize(name: &str, value: Option<usize>) -> Result<(), MailJniError> {
    if value == Some(0) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must be greater than zero"
        )));
    }
    Ok(())
}

fn validate_allowed_ports(name: &str, values: &[u16]) -> Result<(), MailJniError> {
    if values.contains(&0) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} entries must be greater than zero"
        )));
    }
    Ok(())
}
