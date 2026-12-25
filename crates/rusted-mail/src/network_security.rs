use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::Response;
use tokio::net::lookup_host;
use url::{Host, Url};

use crate::dns_config::resolver_from_dns_servers;
use crate::error::MailJniError;
use crate::models::{IpStrategy, RuntimeConfig};

pub(crate) fn parse_public_https_url(value: &str, name: &str) -> Result<Url, MailJniError> {
    let url = Url::parse(value.trim())
        .map_err(|error| MailJniError::InvalidRequest(format!("{name} is invalid: {error}")))?;
    validate_public_https_url(&url, name)?;
    Ok(url)
}

pub(crate) fn validate_public_https_url(url: &Url, name: &str) -> Result<(), MailJniError> {
    if url.scheme() != "https" {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must use https"
        )));
    }
    validate_public_url_host(url, name)
}

pub(crate) fn validate_public_hostname(value: &str, name: &str) -> Result<(), MailJniError> {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not be empty"
        )));
    }
    if is_local_hostname(trimmed) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not target localhost"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_public_ip(ip, name)?;
    }
    Ok(())
}

pub(crate) async fn validate_runtime_host_target(
    value: &str,
    name: &str,
    config: &RuntimeConfig,
) -> Result<(), MailJniError> {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not be empty"
        )));
    }
    if config.effective_allow_private_network_targets() {
        return Ok(());
    }
    let allowlist = config.effective_private_network_allowlist();
    if private_network_target_allowed(trimmed, None, &allowlist) {
        return Ok(());
    }

    validate_public_hostname(trimmed, name)?;
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_public_ip(ip, name)?;
        return Ok(());
    }

    let resolved_ips = resolve_host_ips(trimmed, name, config.effective_dns_servers()).await?;
    let mut saw_address = false;
    for ip in resolved_ips {
        saw_address = true;
        if let Err(error) = validate_public_ip(ip, name) {
            if private_network_target_allowed(trimmed, Some(ip), &allowlist) {
                continue;
            }
            return Err(match error {
                MailJniError::InvalidRequest(_) => MailJniError::InvalidRequest(format!(
                    "{name} resolves to local or private address {ip}"
                )),
                other => other,
            });
        }
    }
    if !saw_address {
        return Err(MailJniError::Network(format!(
            "{name} did not resolve to any IP address"
        )));
    }
    Ok(())
}

pub(crate) async fn resolve_runtime_host_socket_addrs(
    value: &str,
    name: &str,
    port: u16,
    config: &RuntimeConfig,
) -> Result<Vec<SocketAddr>, MailJniError> {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not be empty"
        )));
    }
    let allow_private_network_targets = config.effective_allow_private_network_targets();
    let allowlist = config.effective_private_network_allowlist();
    let host_allowed = private_network_target_allowed(trimmed, None, &allowlist);

    if !allow_private_network_targets && !host_allowed {
        validate_public_hostname(trimmed, name)?;
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_runtime_resolved_ip(
            trimmed,
            ip,
            name,
            allow_private_network_targets,
            host_allowed,
            &allowlist,
        )?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut addrs = Vec::new();
    for ip in resolve_host_ips(trimmed, name, config.effective_dns_servers()).await? {
        validate_runtime_resolved_ip(
            trimmed,
            ip,
            name,
            allow_private_network_targets,
            host_allowed,
            &allowlist,
        )?;
        addrs.push(SocketAddr::new(ip, port));
    }
    addrs = apply_ip_strategy(addrs, config.effective_ip_strategy());
    if addrs.is_empty() {
        return Err(MailJniError::Network(format!(
            "{name} did not resolve to any IP address"
        )));
    }
    Ok(addrs)
}

async fn resolve_host_ips(
    host: &str,
    name: &str,
    dns_servers: &[String],
) -> Result<Vec<IpAddr>, MailJniError> {
    if dns_servers.is_empty() {
        let addrs = lookup_host((host, 0))
            .await
            .map_err(|error| MailJniError::Network(format!("failed to resolve {name}: {error}")))?;
        return Ok(addrs.map(|addr| addr.ip()).collect());
    }

    let resolver = resolver_from_dns_servers(dns_servers)?;
    let lookup = resolver
        .lookup_ip(host)
        .await
        .map_err(|error| MailJniError::Network(format!("failed to resolve {name}: {error}")))?;
    Ok(lookup.iter().collect())
}

fn apply_ip_strategy(addrs: Vec<SocketAddr>, strategy: IpStrategy) -> Vec<SocketAddr> {
    match strategy {
        IpStrategy::System => addrs,
        IpStrategy::Ipv4Only => addrs.into_iter().filter(SocketAddr::is_ipv4).collect(),
        IpStrategy::Ipv6Only => addrs.into_iter().filter(SocketAddr::is_ipv6).collect(),
        IpStrategy::Ipv4AndIpv6 => order_ip_families(addrs, true),
        IpStrategy::Ipv6AndIpv4 => order_ip_families(addrs, false),
    }
}

fn order_ip_families(addrs: Vec<SocketAddr>, ipv4_first: bool) -> Vec<SocketAddr> {
    let (mut ipv4, mut ipv6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv4);
    if ipv4_first {
        ipv4.extend(ipv6);
        ipv4
    } else {
        ipv6.extend(ipv4);
        ipv6
    }
}

pub(crate) fn validate_private_network_allowlist(
    name: &str,
    values: &[String],
) -> Result<(), MailJniError> {
    if values.len() > 64 {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must contain at most 64 entries"
        )));
    }
    for value in values {
        let trimmed = value.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed != value.trim() {
            return Err(MailJniError::InvalidRequest(format!(
                "{name} entries must be non-empty hostnames or IP literals"
            )));
        }
        if trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('@')
            || trimmed.contains('*')
            || (trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err())
        {
            return Err(MailJniError::InvalidRequest(format!(
                "{name} entries must be exact hostnames or IP literals without schemes, ports, paths, or wildcards"
            )));
        }
    }
    Ok(())
}

pub(crate) fn private_network_target_allowed(
    host: &str,
    ip: Option<IpAddr>,
    allowlist: &[&str],
) -> bool {
    let normalized_host = normalize_allowlist_host(host);
    allowlist.iter().any(|entry| {
        let normalized_entry = normalize_allowlist_host(entry);
        if normalized_entry.is_empty() {
            return false;
        }
        if normalized_host.eq_ignore_ascii_case(&normalized_entry) {
            return true;
        }
        match (ip, normalized_entry.parse::<IpAddr>()) {
            (Some(ip), Ok(allowed_ip)) => ip == allowed_ip,
            _ => false,
        }
    })
}

fn normalize_allowlist_host(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn validate_public_url_host(url: &Url, name: &str) -> Result<(), MailJniError> {
    match url.host() {
        Some(Host::Domain(domain)) => validate_public_hostname(domain, name),
        Some(Host::Ipv4(ip)) => validate_public_ip(IpAddr::V4(ip), name),
        Some(Host::Ipv6(ip)) => validate_public_ip(IpAddr::V6(ip), name),
        None => Err(MailJniError::InvalidRequest(format!(
            "{name} must include a host"
        ))),
    }
}

fn validate_runtime_resolved_ip(
    host: &str,
    ip: IpAddr,
    name: &str,
    allow_private_network_targets: bool,
    host_allowed: bool,
    allowlist: &[&str],
) -> Result<(), MailJniError> {
    if allow_private_network_targets
        || host_allowed
        || !is_restricted_ip(ip)
        || private_network_target_allowed(host, Some(ip), allowlist)
    {
        return Ok(());
    }
    Err(MailJniError::InvalidRequest(format!(
        "{name} resolves to local or private address {ip}"
    )))
}

fn validate_public_ip(ip: IpAddr, name: &str) -> Result<(), MailJniError> {
    if is_restricted_ip(ip) {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not target local or private addresses"
        )));
    }
    Ok(())
}

fn is_local_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

pub(crate) fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => restricted_ipv4(ip),
        IpAddr::V6(ip) => restricted_ipv6(ip),
    }
}

fn restricted_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        // Shared address space (RFC 6598), 100.64.0.0/10.
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
}

fn restricted_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    // Both forms reach the embedded IPv4 address: IPv4-mapped directly, and
    // 64:ff9b::/96 through a NAT64 gateway.
    let nat64 = segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    if nat64 || ip.to_ipv4_mapped().is_some() {
        let [.., a, b, c, d] = ip.octets();
        return restricted_ipv4(Ipv4Addr::new(a, b, c, d));
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
}

pub(crate) async fn limited_response_bytes(
    mut response: Response,
    max_bytes: usize,
    body_name: &str,
) -> Result<Vec<u8>, MailJniError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(MailJniError::Network(format!(
            "{body_name} exceeded {max_bytes} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| MailJniError::Network(error.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MailJniError::Network(format!(
                "{body_name} exceeded {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_https_url_validation_rejects_local_and_insecure_targets() {
        assert!(parse_public_https_url("https://example.com/jmap", "url").is_ok());
        for value in [
            "http://example.com",
            "https://localhost",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://[::1]/",
            "https://[fc00::1]/",
        ] {
            assert!(
                matches!(
                    parse_public_https_url(value, "url"),
                    Err(MailJniError::InvalidRequest(_))
                ),
                "URL unexpectedly passed validation: {value}"
            );
        }
    }

    #[test]
    fn public_hostname_validation_rejects_local_literal_hosts() {
        assert!(validate_public_hostname("mail.example.com", "host").is_ok());
        for value in ["localhost", "dev.localhost", "192.168.1.2", "::1"] {
            assert!(
                matches!(
                    validate_public_hostname(value, "host"),
                    Err(MailJniError::InvalidRequest(_))
                ),
                "host unexpectedly passed validation: {value}"
            );
        }
    }

    #[test]
    fn restricted_ip_sees_through_ipv4_in_ipv6_forms() {
        for value in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "::ffff:100.64.0.1",
        ] {
            assert!(is_restricted_ip(value.parse().unwrap()), "{value}");
        }
        for value in [
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_restricted_ip(value.parse().unwrap()), "{value}");
        }
        assert!(parse_public_https_url("https://[::ffff:127.0.0.1]/", "url").is_err());
        assert!(validate_public_hostname("::ffff:10.0.0.1", "host").is_err());
    }

    #[tokio::test]
    async fn runtime_host_target_rejects_private_literals_by_default() {
        let config = RuntimeConfig::default();
        for value in ["127.0.0.1", "10.0.0.1", "fc00::1", "fe80::1"] {
            assert!(
                matches!(
                    validate_runtime_host_target(value, "host", &config).await,
                    Err(MailJniError::InvalidRequest(_))
                ),
                "host unexpectedly passed validation: {value}"
            );
        }
        assert!(
            validate_runtime_host_target("93.184.216.34", "host", &config)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn runtime_host_target_allows_private_literals_when_explicitly_enabled() {
        let mut config = RuntimeConfig::default();
        config.network.allow_private_network_targets = Some(true);
        assert!(
            validate_runtime_host_target("127.0.0.1", "host", &config)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn runtime_host_target_allows_exact_private_allowlist_matches() {
        let mut config = RuntimeConfig::default();
        config
            .network
            .private_network_allowlist
            .push("127.0.0.1".to_string());

        assert!(
            validate_runtime_host_target("127.0.0.1", "host", &config)
                .await
                .is_ok()
        );
        assert!(
            matches!(
                validate_runtime_host_target("127.0.0.2", "host", &config).await,
                Err(MailJniError::InvalidRequest(_))
            ),
            "non-allowlisted private literal unexpectedly passed validation"
        );
    }

    #[tokio::test]
    async fn runtime_socket_resolution_rejects_private_literals_by_default() {
        let config = RuntimeConfig::default();
        assert!(matches!(
            resolve_runtime_host_socket_addrs("127.0.0.1", "host", 993, &config).await,
            Err(MailJniError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn runtime_socket_resolution_allows_exact_private_allowlist_matches() {
        let mut config = RuntimeConfig::default();
        config
            .network
            .private_network_allowlist
            .push("127.0.0.1".to_string());

        let addrs = resolve_runtime_host_socket_addrs("127.0.0.1", "host", 993, &config)
            .await
            .unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:993".parse().unwrap()]);
    }

    #[test]
    fn ip_strategy_filters_and_orders_socket_addresses() {
        let addrs = vec![
            "[2001:db8::1]:993".parse().unwrap(),
            "192.0.2.10:993".parse().unwrap(),
            "[2001:db8::2]:993".parse().unwrap(),
            "192.0.2.11:993".parse().unwrap(),
        ];

        assert_eq!(
            apply_ip_strategy(addrs.clone(), IpStrategy::Ipv4Only),
            vec![
                "192.0.2.10:993".parse().unwrap(),
                "192.0.2.11:993".parse().unwrap()
            ]
        );
        assert_eq!(
            apply_ip_strategy(addrs.clone(), IpStrategy::Ipv6Only),
            vec![
                "[2001:db8::1]:993".parse().unwrap(),
                "[2001:db8::2]:993".parse().unwrap()
            ]
        );
        assert_eq!(
            apply_ip_strategy(addrs.clone(), IpStrategy::Ipv4AndIpv6),
            vec![
                "192.0.2.10:993".parse().unwrap(),
                "192.0.2.11:993".parse().unwrap(),
                "[2001:db8::1]:993".parse().unwrap(),
                "[2001:db8::2]:993".parse().unwrap()
            ]
        );
        assert_eq!(
            apply_ip_strategy(addrs, IpStrategy::Ipv6AndIpv4),
            vec![
                "[2001:db8::1]:993".parse().unwrap(),
                "[2001:db8::2]:993".parse().unwrap(),
                "192.0.2.10:993".parse().unwrap(),
                "192.0.2.11:993".parse().unwrap()
            ]
        );
    }

    #[test]
    fn private_network_allowlist_rejects_ambiguous_entries() {
        for value in [
            "",
            "https://10.0.0.1",
            "10.0.0.1:993",
            "private.example/*",
            "private.example/path",
            "user@private.example",
        ] {
            assert!(
                matches!(
                    validate_private_network_allowlist(
                        "network.privateNetworkAllowlist",
                        &[value.to_string()]
                    ),
                    Err(MailJniError::InvalidRequest(_))
                ),
                "allowlist entry unexpectedly passed validation: {value}"
            );
        }
        assert!(
            validate_private_network_allowlist(
                "network.privateNetworkAllowlist",
                &[
                    "private.example".to_string(),
                    "10.0.0.1".to_string(),
                    "::1".to_string()
                ]
            )
            .is_ok()
        );
    }
}
