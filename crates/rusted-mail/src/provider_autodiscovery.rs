use std::future::Future;
use std::time::Duration;

use hickory_resolver::proto::rr::RData;
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::escape::unescape;
use quick_xml::events::{BytesStart, Event};
use reqwest::redirect::Policy;
use tokio::net::TcpStream;
use tracing::{debug, warn};
use url::form_urlencoded;

use crate::dns_config::{
    configured_resolver, current_runtime_config, reqwest_client_builder_with_config,
};
use crate::error::MailJniError;
use crate::models::{
    DiscoveryConfig, ProviderDiscovery, ProviderDiscoverySource, ProviderPreset, RuntimeConfig,
    ServerConfig, TlsMode, default_timeout_ms,
};
use crate::network_security::{
    is_restricted_ip, limited_response_bytes, parse_public_https_url, validate_public_hostname,
};
use crate::provider_presets::provider_preset;

const DISCOVERY_TIMEOUT_MS: u64 = 5_000;
const MAX_AUTOCONFIG_XML_BYTES: usize = 256 * 1024;

pub async fn autodiscover_provider(
    email_or_domain: String,
) -> Result<ProviderDiscovery, MailJniError> {
    let input = DiscoveryInput::parse(&email_or_domain)?;
    let config = current_runtime_config().await;
    let discovery_config = config.discovery.clone();

    if discovery_config.built_in_presets
        && let Some(preset) = provider_preset(&input.domain)
    {
        return Ok(discovery_from_preset(
            preset,
            ProviderDiscoverySource::BuiltInPreset,
        ));
    }

    if discovery_config.thunderbird_autoconfig
        && let Some(discovery) = thunderbird_autoconfig(&input, &config).await
    {
        return Ok(discovery);
    }

    if discovery_config.thunderbird_ispdb
        && let Some(discovery) = thunderbird_ispdb(&input, &config).await
    {
        return Ok(discovery);
    }

    let mut declined = DeclinedServices::default();
    if discovery_config.dns_srv {
        match dns_srv_discovery(&input).await {
            Ok(discovery) => return Ok(discovery),
            Err(services) => declined = services,
        }
    }

    if discovery_config.host_probe
        && let Some(discovery) = host_probe_discovery(&input, &discovery_config, declined).await
    {
        return Ok(discovery);
    }

    Err(MailJniError::NotFound)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiscoveryInput {
    domain: String,
    email: String,
}

impl DiscoveryInput {
    fn parse(email_or_domain: &str) -> Result<Self, MailJniError> {
        let trimmed = email_or_domain.trim().trim_start_matches('@');
        if trimmed.is_empty() {
            return Err(MailJniError::InvalidRequest(
                "emailOrDomain must not be empty".to_string(),
            ));
        }

        let (domain, email) = if let Some((local, domain)) = trimmed.rsplit_once('@') {
            if local.trim().is_empty() {
                return Err(MailJniError::InvalidRequest(
                    "email address must include a local part".to_string(),
                ));
            }
            let domain = normalize_domain(domain)?;
            (domain.clone(), trimmed.to_ascii_lowercase())
        } else {
            let domain = normalize_domain(trimmed)?;
            (domain.clone(), format!("user@{domain}"))
        };

        Ok(Self { domain, email })
    }
}

fn normalize_domain(domain: &str) -> Result<String, MailJniError> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.contains("..")
        || domain.split('.').any(|label| !valid_domain_label(label))
    {
        return Err(MailJniError::InvalidRequest(format!(
            "invalid email domain: {domain}"
        )));
    }
    validate_public_hostname(&domain, "email domain")?;
    Ok(domain)
}

fn valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn discovery_from_preset(
    preset: ProviderPreset,
    source: ProviderDiscoverySource,
) -> ProviderDiscovery {
    ProviderDiscovery {
        provider: preset.provider,
        domains: preset.domains,
        imap: preset.imap,
        smtp: preset.smtp,
        auth_notes: preset.auth_notes,
        source,
    }
}

async fn thunderbird_autoconfig(
    input: &DiscoveryInput,
    config: &RuntimeConfig,
) -> Option<ProviderDiscovery> {
    let encoded_email: String = form_urlencoded::byte_serialize(input.email.as_bytes()).collect();
    let urls = [
        (
            format!(
                "https://autoconfig.{}/mail/config-v1.1.xml?emailaddress={encoded_email}",
                input.domain
            ),
            ProviderDiscoverySource::ThunderbirdAutoconfig,
        ),
        (
            format!(
                "https://{}/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress={encoded_email}",
                input.domain
            ),
            ProviderDiscoverySource::ThunderbirdAutoconfig,
        ),
    ];

    for (url, source) in urls {
        if let Some(discovery) = fetch_thunderbird_xml(&url, input, source, config).await {
            return Some(discovery);
        }
    }

    None
}

async fn thunderbird_ispdb(
    input: &DiscoveryInput,
    config: &RuntimeConfig,
) -> Option<ProviderDiscovery> {
    let url = format!("https://autoconfig.thunderbird.net/v1.1/{}", input.domain);
    fetch_thunderbird_xml(
        &url,
        input,
        ProviderDiscoverySource::ThunderbirdIspdb,
        config,
    )
    .await
}

async fn fetch_thunderbird_xml(
    url: &str,
    input: &DiscoveryInput,
    source: ProviderDiscoverySource,
    config: &RuntimeConfig,
) -> Option<ProviderDiscovery> {
    let url = parse_public_https_url(url, "autoconfig URL").ok()?;
    let timeout_ms = config.discovery.timeout_ms.unwrap_or(DISCOVERY_TIMEOUT_MS);
    let builder = reqwest::Client::builder().redirect(Policy::none());
    let client = reqwest_client_builder_with_config(builder, config, Some(timeout_ms))
        .ok()?
        .build()
        .ok()?;
    let response = match client.get(url.clone()).send().await {
        Ok(response) => response,
        Err(error) => {
            debug!(%url, error = %error, "mail autoconfig fetch failed");
            return None;
        }
    };
    if !response.status().is_success() {
        debug!(%url, status = %response.status(), "mail autoconfig fetch returned non-success");
        return None;
    }

    let max_bytes = config
        .discovery
        .max_autoconfig_bytes
        .unwrap_or(MAX_AUTOCONFIG_XML_BYTES);
    let xml = match limited_response_bytes(response, max_bytes, "mail autoconfig").await {
        Ok(xml) => String::from_utf8_lossy(&xml).into_owned(),
        Err(error) => {
            debug!(%url, error = %error, "mail autoconfig body read failed");
            return None;
        }
    };

    parse_thunderbird_config(&xml, &input.domain, source)
}

fn parse_thunderbird_config(
    xml: &str,
    fallback_domain: &str,
    source: ProviderDiscoverySource,
) -> Option<ProviderDiscovery> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut domains = Vec::new();
    let mut display_name = None;
    let mut display_short_name = None;
    let mut current_field: Option<String> = None;
    let mut current_server: Option<XmlServer> = None;
    let mut imap_servers = Vec::new();
    let mut smtp_servers = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                let name = element_name(&start);
                match name.as_str() {
                    "incomingServer" => {
                        if attr_value(&start, b"type").as_deref() == Some("imap") {
                            current_server = Some(XmlServer::new(ServerKind::Imap));
                        }
                    }
                    "outgoingServer" => {
                        if attr_value(&start, b"type").as_deref() == Some("smtp") {
                            current_server = Some(XmlServer::new(ServerKind::Smtp));
                        }
                    }
                    "domain" | "displayName" | "displayShortName" | "hostname" | "port"
                    | "socketType" => current_field = Some(name),
                    _ => {}
                }
            }
            Ok(Event::Text(text)) => {
                let Ok(decoded) = text.decode() else {
                    continue;
                };
                let text = unescape(&decoded).ok()?.trim().to_string();
                if text.is_empty() {
                    continue;
                }
                apply_thunderbird_text(
                    current_field.as_deref(),
                    text,
                    &mut domains,
                    &mut display_name,
                    &mut display_short_name,
                    &mut current_server,
                );
            }
            Ok(Event::End(end)) => {
                let name = String::from_utf8_lossy(end.name().as_ref()).into_owned();
                match name.as_str() {
                    "incomingServer" | "outgoingServer" => {
                        if let Some(server) = current_server.take() {
                            match server.kind {
                                ServerKind::Imap => imap_servers.push(server),
                                ServerKind::Smtp => smtp_servers.push(server),
                            }
                        }
                    }
                    "domain" | "displayName" | "displayShortName" | "hostname" | "port"
                    | "socketType" => current_field = None,
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => {
                debug!(error = %error, "failed to parse Thunderbird autoconfig XML");
                return None;
            }
            _ => {}
        }
    }

    let imap = first_secure_server(imap_servers)?;
    let smtp = first_secure_server(smtp_servers)?;
    if domains.is_empty() {
        domains.push(fallback_domain.to_string());
    }

    Some(ProviderDiscovery {
        provider: display_name
            .or(display_short_name)
            .unwrap_or_else(|| fallback_domain.to_string()),
        domains,
        imap,
        smtp,
        auth_notes: "Discovered from Thunderbird-compatible mail autoconfiguration.".to_string(),
        source,
    })
}

fn apply_thunderbird_text(
    current_field: Option<&str>,
    text: String,
    domains: &mut Vec<String>,
    display_name: &mut Option<String>,
    display_short_name: &mut Option<String>,
    current_server: &mut Option<XmlServer>,
) {
    match current_field {
        Some("domain") if current_server.is_none() => domains.push(text),
        Some("displayName") if current_server.is_none() => *display_name = Some(text),
        Some("displayShortName") if current_server.is_none() => *display_short_name = Some(text),
        Some("hostname") => update_current_server(current_server, |server| {
            server.hostname = Some(text);
        }),
        Some("port") => update_current_server(current_server, |server| {
            server.port = text.parse::<u16>().ok();
        }),
        Some("socketType") => update_current_server(current_server, |server| {
            server.tls = tls_from_socket_type(&text);
        }),
        _ => {}
    }
}

fn update_current_server(
    current_server: &mut Option<XmlServer>,
    update: impl FnOnce(&mut XmlServer),
) {
    if let Some(server) = current_server {
        update(server);
    }
}

fn element_name(start: &BytesStart<'_>) -> String {
    String::from_utf8_lossy(start.name().as_ref()).into_owned()
}

fn attr_value(start: &BytesStart<'_>, name: &[u8]) -> Option<String> {
    for attr in start.attributes().flatten() {
        if attr.key.as_ref() == name {
            return attr
                .decoded_and_normalized_value(XmlVersion::Implicit1_0, start.decoder())
                .ok()
                .map(std::borrow::Cow::into_owned);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerKind {
    Imap,
    Smtp,
}

#[derive(Debug, Clone)]
struct XmlServer {
    kind: ServerKind,
    hostname: Option<String>,
    port: Option<u16>,
    tls: Option<TlsMode>,
}

impl XmlServer {
    fn new(kind: ServerKind) -> Self {
        Self {
            kind,
            hostname: None,
            port: None,
            tls: None,
        }
    }
}

fn tls_from_socket_type(value: &str) -> Option<TlsMode> {
    match value.trim().to_ascii_uppercase().as_str() {
        "SSL" => Some(TlsMode::Tls),
        "STARTTLS" => Some(TlsMode::StartTls),
        _ => None,
    }
}

fn first_secure_server(servers: Vec<XmlServer>) -> Option<ServerConfig> {
    servers.into_iter().find_map(|server| {
        let host = server.hostname?;
        // Unsubstituted placeholders such as %EMAILDOMAIN% are not hostnames.
        if host.contains('%') {
            return None;
        }
        validate_public_hostname(&host, "mail server hostname").ok()?;
        Some(ServerConfig {
            host,
            port: server.port?,
            tls: server.tls?,
            timeout_ms: default_timeout_ms(),
        })
    })
}

/// Transport modes a domain explicitly declined through an SRV target of ".".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DeclinedModes {
    tls: bool,
    start_tls: bool,
}

impl DeclinedModes {
    fn mark(&mut self, tls: TlsMode) {
        match tls {
            TlsMode::Tls => self.tls = true,
            TlsMode::StartTls => self.start_tls = true,
        }
    }

    fn allows(self, tls: TlsMode) -> bool {
        match tls {
            TlsMode::Tls => !self.tls,
            TlsMode::StartTls => !self.start_tls,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DeclinedServices {
    imap: DeclinedModes,
    smtp: DeclinedModes,
}

async fn dns_srv_discovery(input: &DiscoveryInput) -> Result<ProviderDiscovery, DeclinedServices> {
    let imap = srv_server(
        &input.domain,
        &[
            ("_imaps._tcp", TlsMode::Tls),
            ("_imap._tcp", TlsMode::StartTls),
        ],
    )
    .await;
    let smtp = srv_server(
        &input.domain,
        &[
            ("_submissions._tcp", TlsMode::Tls),
            ("_submission._tcp", TlsMode::StartTls),
            ("_smtps._tcp", TlsMode::Tls),
        ],
    )
    .await;
    let (imap, smtp) = match (imap, smtp) {
        (Ok(imap), Ok(smtp)) => (imap, smtp),
        (imap, smtp) => {
            return Err(DeclinedServices {
                imap: imap.err().unwrap_or_default(),
                smtp: smtp.err().unwrap_or_default(),
            });
        }
    };

    Ok(ProviderDiscovery {
        provider: input.domain.clone(),
        domains: vec![input.domain.clone()],
        auth_notes: srv_auth_notes(&input.domain, [&imap.host, &smtp.host]),
        imap,
        smtp,
        source: ProviderDiscoverySource::DnsSrv,
    })
}

/// RFC 8314 section 5.1: targets outside the queried domain need the user's
/// confirmation, because an unsigned SRV answer can be forged.
fn srv_auth_notes(domain: &str, hosts: [&str; 2]) -> String {
    let mut notes = "Discovered from DNS SRV records.".to_string();
    let foreign: Vec<_> = hosts
        .into_iter()
        .filter(|host| {
            let host = host.to_ascii_lowercase();
            host.strip_suffix(domain)
                .is_none_or(|prefix| !prefix.is_empty() && !prefix.ends_with('.'))
        })
        .collect();
    if !foreign.is_empty() {
        notes.push_str(&format!(
            " Warning: {} is outside {domain}; confirm it with the user before connecting.",
            foreign.join(", ")
        ));
    }
    notes
}

async fn srv_server(
    domain: &str,
    services: &[(&str, TlsMode)],
) -> Result<ServerConfig, DeclinedModes> {
    let mut declined = DeclinedModes::default();
    let resolver = match configured_resolver().await {
        Ok(resolver) => resolver,
        Err(error) => {
            debug!(error = %error, "failed to initialize DNS resolver");
            return Err(declined);
        }
    };

    for (service, tls) in services {
        let name = format!("{service}.{domain}");
        let lookup = match resolver.srv_lookup(name.clone()).await {
            Ok(lookup) => lookup,
            Err(error) => {
                debug!(%name, error = %error, "DNS SRV lookup failed");
                continue;
            }
        };
        let candidates: Vec<_> = lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::SRV(srv) => Some(SrvCandidate {
                    host: srv.target.to_utf8().trim_end_matches('.').to_string(),
                    port: srv.port,
                    priority: srv.priority,
                    weight: srv.weight,
                }),
                _ => None,
            })
            .collect();
        if srv_service_declined(&candidates) {
            declined.mark(*tls);
        } else if let Some(server) = select_srv_candidate(candidates, *tls) {
            return Ok(server);
        }
    }

    Err(declined)
}

/// RFC 6186 section 3.4: a target of "." (empty once the root dot is trimmed)
/// means the service is not available at the domain.
fn srv_service_declined(candidates: &[SrvCandidate]) -> bool {
    !candidates.is_empty()
        && candidates
            .iter()
            .all(|candidate| candidate.host.is_empty() || candidate.host == ".")
}

#[derive(Debug, Clone)]
struct SrvCandidate {
    host: String,
    port: u16,
    priority: u16,
    weight: u16,
}

fn select_srv_candidate(
    candidates: impl IntoIterator<Item = SrvCandidate>,
    tls: TlsMode,
) -> Option<ServerConfig> {
    let candidate = candidates
        .into_iter()
        .filter(|candidate| {
            !candidate.host.is_empty()
                && candidate.host != "."
                && validate_public_hostname(&candidate.host, "SRV target").is_ok()
        })
        .min_by_key(|candidate| (candidate.priority, std::cmp::Reverse(candidate.weight)))?;
    Some(ServerConfig {
        host: candidate.host,
        port: candidate.port,
        tls,
        timeout_ms: default_timeout_ms(),
    })
}

async fn host_probe_discovery(
    input: &DiscoveryInput,
    config: &DiscoveryConfig,
    declined: DeclinedServices,
) -> Option<ProviderDiscovery> {
    let timeout_ms = config.timeout_ms.unwrap_or(DISCOVERY_TIMEOUT_MS);
    let imap = first_reachable(
        &[
            (format!("imap.{}", input.domain), 993, TlsMode::Tls),
            (format!("mail.{}", input.domain), 993, TlsMode::Tls),
            (input.domain.clone(), 993, TlsMode::Tls),
            (format!("imap.{}", input.domain), 143, TlsMode::StartTls),
            (format!("mail.{}", input.domain), 143, TlsMode::StartTls),
            (input.domain.clone(), 143, TlsMode::StartTls),
        ],
        declined.imap,
        timeout_ms,
        |host, port| tcp_reachable(host, port, timeout_ms),
    )
    .await?;
    let smtp = first_reachable(
        &[
            (format!("smtp.{}", input.domain), 465, TlsMode::Tls),
            (format!("mail.{}", input.domain), 465, TlsMode::Tls),
            (format!("smtp.{}", input.domain), 587, TlsMode::StartTls),
            (format!("mail.{}", input.domain), 587, TlsMode::StartTls),
        ],
        declined.smtp,
        timeout_ms,
        |host, port| tcp_reachable(host, port, timeout_ms),
    )
    .await?;

    Some(ProviderDiscovery {
        provider: input.domain.clone(),
        domains: vec![input.domain.clone()],
        imap,
        smtp,
        auth_notes: "Discovered by probing common IMAP and SMTP hostnames.".to_string(),
        source: ProviderDiscoverySource::HostProbe,
    })
}

async fn first_reachable<F, Fut>(
    candidates: &[(String, u16, TlsMode)],
    declined: DeclinedModes,
    timeout_ms: u64,
    mut reachable: F,
) -> Option<ServerConfig>
where
    F: FnMut(String, u16) -> Fut,
    Fut: Future<Output = bool>,
{
    for (host, port, tls) in candidates {
        if declined.allows(*tls) && reachable(host.clone(), *port).await {
            return Some(ServerConfig {
                host: host.clone(),
                port: *port,
                tls: *tls,
                timeout_ms,
            });
        }
    }
    None
}

async fn tcp_reachable(host: String, port: u16, timeout_ms: u64) -> bool {
    if validate_public_hostname(&host, "mail host probe").is_err() {
        return false;
    }
    let timeout = Duration::from_millis(timeout_ms);
    let Ok(resolver) = configured_resolver().await else {
        return false;
    };
    let Ok(lookup) = resolver.lookup_ip(host.as_str()).await else {
        return false;
    };
    let addrs: Vec<_> = lookup
        .iter()
        .filter(|ip| !is_restricted_ip(*ip))
        .map(|ip| std::net::SocketAddr::new(ip, port))
        .collect();
    if addrs.is_empty() {
        debug!(%host, port, "mail host probe resolved only local or private addresses");
        return false;
    }

    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => return true,
            Ok(Err(error)) => {
                debug!(%host, port, error = %error, "mail host probe failed");
            }
            Err(_) => {
                warn!(%host, port, "mail host probe timed out");
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_input_accepts_email_or_domain() {
        let email = DiscoveryInput::parse("Person@Example.COM").unwrap();
        assert_eq!(email.domain, "example.com");
        assert_eq!(email.email, "person@example.com");

        let domain = DiscoveryInput::parse("@Example.COM.").unwrap();
        assert_eq!(domain.domain, "example.com");
        assert_eq!(domain.email, "user@example.com");
    }

    #[test]
    fn discovery_input_rejects_malformed_domains() {
        assert!(matches!(
            DiscoveryInput::parse(""),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            DiscoveryInput::parse("localhost"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            DiscoveryInput::parse("me@example..com"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            DiscoveryInput::parse("me@-example.com"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            DiscoveryInput::parse("me@127.0.0.1"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            DiscoveryInput::parse("me@10.0.0.1"),
            Err(MailJniError::InvalidRequest(_))
        ));
    }

    #[test]
    fn thunderbird_parser_selects_secure_imap_and_smtp() {
        let xml = r#"<?xml version="1.0"?>
<clientConfig version="1.1">
  <emailProvider id="example.com">
    <domain>example.com</domain>
    <displayName>Example Mail</displayName>
    <incomingServer type="pop3">
      <hostname>pop.example.com</hostname>
      <port>995</port>
      <socketType>SSL</socketType>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>plain.example.com</hostname>
      <port>143</port>
      <socketType>plain</socketType>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.example.com</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.com</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

        let discovery = parse_thunderbird_config(
            xml,
            "fallback.example",
            ProviderDiscoverySource::ThunderbirdAutoconfig,
        )
        .unwrap();
        assert_eq!(discovery.provider, "Example Mail");
        assert_eq!(discovery.domains, vec!["example.com"]);
        assert_eq!(discovery.imap.host, "imap.example.com");
        assert_eq!(discovery.imap.port, 993);
        assert!(matches!(discovery.imap.tls, TlsMode::Tls));
        assert_eq!(discovery.smtp.host, "smtp.example.com");
        assert_eq!(discovery.smtp.port, 587);
        assert!(matches!(discovery.smtp.tls, TlsMode::StartTls));
    }

    #[test]
    fn thunderbird_parser_requires_both_imap_and_smtp() {
        let xml = r#"<clientConfig version="1.1">
  <emailProvider id="example.com">
    <incomingServer type="imap">
      <hostname>imap.example.com</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
    </incomingServer>
  </emailProvider>
</clientConfig>"#;
        assert!(
            parse_thunderbird_config(
                xml,
                "example.com",
                ProviderDiscoverySource::ThunderbirdIspdb
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn first_reachable_uses_first_candidate_that_connects() {
        let candidates = vec![
            ("imap.example.com".to_string(), 993, TlsMode::Tls),
            ("mail.example.com".to_string(), 143, TlsMode::StartTls),
        ];

        let server = first_reachable(
            &candidates,
            DeclinedModes::default(),
            DISCOVERY_TIMEOUT_MS,
            |host, port| async move { host == "mail.example.com" && port == 143 },
        )
        .await
        .unwrap();

        assert_eq!(server.host, "mail.example.com");
        assert_eq!(server.port, 143);
        assert!(matches!(server.tls, TlsMode::StartTls));
    }

    #[tokio::test]
    async fn srv_declined_services_are_not_probed() {
        let root = SrvCandidate {
            host: String::new(),
            port: 0,
            priority: 0,
            weight: 0,
        };
        let real = SrvCandidate {
            host: "imap.example.com".to_string(),
            ..root.clone()
        };
        assert!(srv_service_declined(std::slice::from_ref(&root)));
        assert!(!srv_service_declined(&[root, real]));
        assert!(!srv_service_declined(&[]));

        let candidates = vec![
            ("imap.example.com".to_string(), 993, TlsMode::Tls),
            ("imap.example.com".to_string(), 143, TlsMode::StartTls),
        ];
        let mut declined = DeclinedModes::default();
        declined.mark(TlsMode::Tls);
        let server = first_reachable(&candidates, declined, 1, |_, _| async { true })
            .await
            .unwrap();
        assert_eq!(server.port, 143);
        declined.mark(TlsMode::StartTls);
        assert!(
            first_reachable(&candidates, declined, 1, |_, _| async { true })
                .await
                .is_none()
        );
    }

    #[test]
    fn srv_notes_warn_about_targets_outside_the_domain() {
        let warns = |host| srv_auth_notes("example.com", [host, "smtp.example.com"]).contains(host);
        assert!(!warns("imap.example.com"));
        assert!(!warns("IMAP.Example.com"));
        assert!(!warns("example.com"));
        assert!(warns("imap.attacker.net"));
        assert!(warns("notexample.com"));
    }

    #[test]
    fn thunderbird_parser_skips_hostnames_with_placeholders() {
        let server = |host: &str| XmlServer {
            kind: ServerKind::Imap,
            hostname: Some(host.to_string()),
            port: Some(993),
            tls: Some(TlsMode::Tls),
        };
        let selected = first_secure_server(vec![
            server("imap.%EMAILDOMAIN%"),
            server("imap.example.com"),
        ])
        .unwrap();
        assert_eq!(selected.host, "imap.example.com");
        assert!(first_secure_server(vec![server("%EMAILDOMAIN%")]).is_none());
    }

    #[test]
    fn srv_selection_uses_lowest_priority_then_highest_weight() {
        let server = select_srv_candidate(
            vec![
                SrvCandidate {
                    host: "slow.example.com".to_string(),
                    port: 993,
                    priority: 20,
                    weight: 100,
                },
                SrvCandidate {
                    host: "preferred-light.example.com".to_string(),
                    port: 993,
                    priority: 10,
                    weight: 5,
                },
                SrvCandidate {
                    host: "preferred-heavy.example.com".to_string(),
                    port: 993,
                    priority: 10,
                    weight: 50,
                },
            ],
            TlsMode::Tls,
        )
        .unwrap();

        assert_eq!(server.host, "preferred-heavy.example.com");
    }

    #[test]
    fn srv_selection_rejects_local_targets() {
        assert!(
            select_srv_candidate(
                vec![SrvCandidate {
                    host: "localhost".to_string(),
                    port: 993,
                    priority: 0,
                    weight: 0,
                }],
                TlsMode::Tls,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn tcp_probe_rejects_local_listener() {
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind local test listener: {error}"),
        };
        let port = listener.local_addr().unwrap().port();

        assert!(!tcp_reachable("127.0.0.1".to_string(), port, DISCOVERY_TIMEOUT_MS).await);
    }
}
