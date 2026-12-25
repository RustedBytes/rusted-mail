use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::error::MailJniError;
use crate::models::RuntimeConfig;
use crate::network_security::{is_restricted_ip, private_network_target_allowed};

const DEFAULT_DNS_PORT: u16 = 53;

#[derive(Clone)]
struct ConfiguredDnsResolver {
    resolver: TokioResolver,
    allow_private_network_targets: bool,
    private_network_allowlist: Vec<String>,
}

impl Resolve for ConfiguredDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.resolver.clone();
        let allow_private_network_targets = self.allow_private_network_targets;
        let private_network_allowlist = self.private_network_allowlist.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let lookup = resolver.lookup_ip(host.clone()).await?;
            let addrs = resolved_socket_addrs(
                &host,
                lookup.iter(),
                allow_private_network_targets,
                &private_network_allowlist,
            )?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

fn resolved_socket_addrs(
    host: &str,
    ips: impl IntoIterator<Item = IpAddr>,
    allow_private_network_targets: bool,
    private_network_allowlist: &[String],
) -> Result<Vec<SocketAddr>, std::io::Error> {
    let mut addrs = Vec::new();
    let allowlist = private_network_allowlist
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    for ip in ips {
        if !allow_private_network_targets
            && is_restricted_ip(ip)
            && !private_network_target_allowed(host, Some(ip), &allowlist)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("DNS resolution for {host} returned restricted address {ip}"),
            ));
        }
        addrs.push(SocketAddr::new(ip, 0));
    }
    Ok(addrs)
}

pub(crate) fn validate_dns_servers(values: &[String]) -> Result<(), MailJniError> {
    if values.len() > 8 {
        return Err(MailJniError::InvalidRequest(
            "dnsServers must contain at most 8 entries".to_string(),
        ));
    }
    for value in values {
        parse_dns_server(value)?;
    }
    Ok(())
}

pub(crate) fn resolver_from_dns_servers(values: &[String]) -> Result<TokioResolver, MailJniError> {
    if values.is_empty() {
        return TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|error| {
                MailJniError::Network(format!("failed to initialize DNS resolver: {error}"))
            });
    }

    let nameservers = values
        .iter()
        .map(|value| {
            let (ip, port) = parse_dns_server(value)?;
            let mut udp = ConnectionConfig::udp();
            udp.port = port;
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = port;
            Ok(NameServerConfig::new(ip, true, vec![udp, tcp]))
        })
        .collect::<Result<Vec<_>, MailJniError>>()?;
    let config = ResolverConfig::from_parts(None, vec![], nameservers);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(ResolverOpts::default())
        .build()
        .map_err(|error| {
            MailJniError::Network(format!("failed to initialize DNS resolver: {error}"))
        })
}

fn reqwest_client_builder_with_dns_policy(
    builder: reqwest::ClientBuilder,
    values: &[String],
    allow_private_network_targets: bool,
    private_network_allowlist: &[String],
) -> Result<reqwest::ClientBuilder, MailJniError> {
    if values.is_empty() && allow_private_network_targets {
        return Ok(builder);
    }
    let resolver = ConfiguredDnsResolver {
        resolver: resolver_from_dns_servers(values)?,
        allow_private_network_targets,
        private_network_allowlist: private_network_allowlist.to_vec(),
    };
    Ok(builder.dns_resolver(Arc::new(resolver)))
}

pub(crate) fn reqwest_client_builder_with_config(
    builder: reqwest::ClientBuilder,
    config: &RuntimeConfig,
    timeout_ms: Option<u64>,
) -> Result<reqwest::ClientBuilder, MailJniError> {
    let private_network_allowlist = config
        .effective_private_network_allowlist()
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let mut builder = reqwest_client_builder_with_dns_policy(
        builder,
        config.effective_dns_servers(),
        config.effective_allow_private_network_targets(),
        &private_network_allowlist,
    )?;
    if let Some(timeout_ms) = timeout_ms
        .or(config.network.request_timeout_ms)
        .or(config.network.timeout_ms)
    {
        builder = builder.timeout(Duration::from_millis(timeout_ms));
    }
    if let Some(connect_timeout_ms) = config.network.connect_timeout_ms {
        builder = builder.connect_timeout(Duration::from_millis(connect_timeout_ms));
    }
    if let Some(proxy_url) = config.network.proxy_url.as_deref() {
        builder = builder.proxy(
            reqwest::Proxy::all(proxy_url.trim())
                .map_err(|error| MailJniError::InvalidRequest(error.to_string()))?,
        );
    }
    if let Some(user_agent) = config.network.user_agent.as_deref() {
        builder = builder.user_agent(user_agent.trim().to_string());
    }
    if config.security.allow_invalid_certificates_for_testing {
        builder = builder.danger_accept_invalid_certs(true);
    }
    if let Some(version) = config.security.minimum_tls_version.as_deref() {
        let version = match version {
            "TLS1_2" | "tls1.2" => reqwest::tls::Version::TLS_1_2,
            "TLS1_3" | "tls1.3" => reqwest::tls::Version::TLS_1_3,
            _ => {
                return Err(MailJniError::InvalidRequest(
                    "security.minimumTlsVersion must be TLS1_2 or TLS1_3".to_string(),
                ));
            }
        };
        builder = builder.min_tls_version(version);
    }
    for anchor in &config.security.custom_trust_anchor_der_base64 {
        let der = base64::engine::general_purpose::STANDARD
            .decode(anchor.trim())
            .map_err(|error| {
                MailJniError::InvalidRequest(format!(
                    "customTrustAnchorDerBase64 contains invalid base64: {error}"
                ))
            })?;
        let cert = reqwest::Certificate::from_der(&der).map_err(|error| {
            MailJniError::InvalidRequest(format!(
                "customTrustAnchorDerBase64 contains an invalid DER certificate: {error}"
            ))
        })?;
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder)
}

pub(crate) fn reqwest_client_builder_customizer_with_config(
    config: &RuntimeConfig,
) -> Result<Arc<dyn Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder + Send + Sync>, MailJniError>
{
    let resolver = if config.effective_dns_servers().is_empty()
        && config.effective_allow_private_network_targets()
    {
        None
    } else {
        Some(Arc::new(ConfiguredDnsResolver {
            resolver: resolver_from_dns_servers(config.effective_dns_servers())?,
            allow_private_network_targets: config.effective_allow_private_network_targets(),
            private_network_allowlist: config
                .effective_private_network_allowlist()
                .into_iter()
                .map(str::to_string)
                .collect(),
        }))
    };
    let proxy = config
        .network
        .proxy_url
        .as_deref()
        .map(|proxy_url| {
            reqwest::Proxy::all(proxy_url.trim())
                .map_err(|error| MailJniError::InvalidRequest(error.to_string()))
        })
        .transpose()?;
    let user_agent = config
        .network
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let connect_timeout = config.network.connect_timeout_ms.map(Duration::from_millis);
    let allow_invalid_certificates = config.security.allow_invalid_certificates_for_testing;
    let minimum_tls_version = config
        .security
        .minimum_tls_version
        .as_deref()
        .map(|version| match version {
            "TLS1_2" | "tls1.2" => Ok(reqwest::tls::Version::TLS_1_2),
            "TLS1_3" | "tls1.3" => Ok(reqwest::tls::Version::TLS_1_3),
            _ => Err(MailJniError::InvalidRequest(
                "security.minimumTlsVersion must be TLS1_2 or TLS1_3".to_string(),
            )),
        })
        .transpose()?;
    let custom_trust_anchors = config
        .security
        .custom_trust_anchor_der_base64
        .iter()
        .map(|anchor| {
            let der = base64::engine::general_purpose::STANDARD
                .decode(anchor.trim())
                .map_err(|error| {
                    MailJniError::InvalidRequest(format!(
                        "customTrustAnchorDerBase64 contains invalid base64: {error}"
                    ))
                })?;
            reqwest::Certificate::from_der(&der).map_err(|error| {
                MailJniError::InvalidRequest(format!(
                    "customTrustAnchorDerBase64 contains an invalid DER certificate: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Arc::new(move |mut builder| {
        if let Some(resolver) = resolver.as_ref() {
            builder = builder.dns_resolver(resolver.clone());
        }
        if let Some(proxy) = proxy.as_ref() {
            builder = builder.proxy(proxy.clone());
        }
        if let Some(user_agent) = user_agent.as_ref() {
            builder = builder.user_agent(user_agent.clone());
        }
        if let Some(connect_timeout) = connect_timeout {
            builder = builder.connect_timeout(connect_timeout);
        }
        if allow_invalid_certificates {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(version) = minimum_tls_version {
            builder = builder.min_tls_version(version);
        }
        for cert in &custom_trust_anchors {
            builder = builder.add_root_certificate(cert.clone());
        }
        builder
    }))
}

pub(crate) async fn current_runtime_config() -> RuntimeConfig {
    crate::session::runtime_config().lock().await.clone()
}

pub(crate) async fn configured_resolver() -> Result<TokioResolver, MailJniError> {
    let dns_servers = crate::session::runtime_config()
        .lock()
        .await
        .effective_dns_servers()
        .to_vec()
        .clone();
    resolver_from_dns_servers(&dns_servers)
}

fn parse_dns_server(value: &str) -> Result<(IpAddr, u16), MailJniError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "dnsServers entries must not be empty".to_string(),
        ));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_dns_ip(ip)?;
        return Ok((ip, DEFAULT_DNS_PORT));
    }

    let addr = trimmed.parse::<SocketAddr>().map_err(|error| {
        MailJniError::InvalidRequest(format!(
            "dnsServers entry {trimmed} must be an IP address with optional port: {error}"
        ))
    })?;
    if addr.port() == 0 {
        return Err(MailJniError::InvalidRequest(
            "dnsServers port must be greater than zero".to_string(),
        ));
    }
    validate_dns_ip(addr.ip())?;
    Ok((addr.ip(), addr.port()))
}

fn validate_dns_ip(ip: IpAddr) -> Result<(), MailJniError> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(MailJniError::InvalidRequest(
            "dnsServers entries must not be unspecified or multicast addresses".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_server_parser_accepts_ip_literals_with_optional_ports() {
        assert_eq!(
            parse_dns_server("1.1.1.1").unwrap(),
            ("1.1.1.1".parse().unwrap(), 53)
        );
        assert_eq!(
            parse_dns_server("1.1.1.1:5353").unwrap(),
            ("1.1.1.1".parse().unwrap(), 5353)
        );
        assert_eq!(
            parse_dns_server("[2606:4700:4700::1111]:5353").unwrap(),
            ("2606:4700:4700::1111".parse().unwrap(), 5353)
        );
    }

    #[test]
    fn dns_server_parser_rejects_invalid_entries() {
        for value in ["", "dns.example.com", "0.0.0.0", "224.0.0.1", "1.1.1.1:0"] {
            assert!(
                matches!(
                    parse_dns_server(value),
                    Err(MailJniError::InvalidRequest(_))
                ),
                "DNS server unexpectedly passed validation: {value}"
            );
        }
    }

    #[test]
    fn reqwest_dns_policy_rejects_restricted_resolved_ips_by_default() {
        let error = resolved_socket_addrs(
            "example.test",
            [
                "93.184.216.34".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ],
            false,
            &[],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("restricted address"));
    }

    #[test]
    fn reqwest_dns_policy_rejects_ipv4_mapped_private_addresses() {
        let mapped = ["::ffff:127.0.0.1".parse().unwrap()];
        assert!(resolved_socket_addrs("example.test", mapped, false, &[]).is_err());
    }

    #[test]
    fn reqwest_dns_policy_allows_restricted_resolved_ips_when_explicitly_enabled() {
        let addrs = resolved_socket_addrs(
            "private.example.test",
            ["127.0.0.1".parse().unwrap()],
            true,
            &[],
        )
        .unwrap();
        assert_eq!(addrs[0].ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn reqwest_dns_policy_allows_exact_private_allowlist_matches() {
        let addrs = resolved_socket_addrs(
            "private.example.test",
            ["127.0.0.1".parse().unwrap()],
            false,
            &["private.example.test".to_string()],
        )
        .unwrap();
        assert_eq!(addrs[0].ip(), "127.0.0.1".parse::<IpAddr>().unwrap());

        let addrs = resolved_socket_addrs(
            "other.example.test",
            ["10.0.0.10".parse().unwrap()],
            false,
            &["10.0.0.10".to_string()],
        )
        .unwrap();
        assert_eq!(addrs[0].ip(), "10.0.0.10".parse::<IpAddr>().unwrap());
    }
}
