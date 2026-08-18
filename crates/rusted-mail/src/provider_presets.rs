use crate::models::{ProviderPreset, ServerConfig, TlsMode};

#[must_use]
pub fn provider_preset(email_or_domain: &str) -> Option<ProviderPreset> {
    let domain = email_or_domain
        .rsplit_once('@')
        .map_or(email_or_domain, |(_, domain)| domain)
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();

    presets()
        .into_iter()
        .find(|preset| preset.domains.iter().any(|candidate| candidate == &domain))
}

fn presets() -> Vec<ProviderPreset> {
    vec![
        preset(
            "Gmail",
            &["gmail.com", "googlemail.com"],
            ServerPreset::tls("imap.gmail.com", 993),
            ServerPreset::tls("smtp.gmail.com", 465),
            "Use OAuth where possible; password auth requires an app password.",
        ),
        preset(
            "Outlook",
            &["outlook.com", "hotmail.com", "live.com", "msn.com"],
            ServerPreset::tls("outlook.office365.com", 993),
            ServerPreset::start_tls("smtp-mail.outlook.com", 587),
            "Use OAuth where possible; some tenants disable password auth.",
        ),
        preset(
            "Yahoo",
            &["yahoo.com", "ymail.com", "rocketmail.com"],
            ServerPreset::tls("imap.mail.yahoo.com", 993),
            ServerPreset::tls("smtp.mail.yahoo.com", 465),
            "Password auth usually requires an app password.",
        ),
        preset(
            "iCloud",
            &["icloud.com", "me.com", "mac.com"],
            ServerPreset::tls("imap.mail.me.com", 993),
            ServerPreset::start_tls("smtp.mail.me.com", 587),
            "Password auth requires an app-specific password.",
        ),
        preset(
            "Fastmail",
            &["fastmail.com", "fastmail.fm"],
            ServerPreset::tls("imap.fastmail.com", 993),
            ServerPreset::tls("smtp.fastmail.com", 465),
            "Password auth requires an app password when two-step verification is enabled.",
        ),
    ]
}

#[derive(Clone, Copy)]
struct ServerPreset {
    host: &'static str,
    port: u16,
    tls: TlsMode,
}

impl ServerPreset {
    const fn tls(host: &'static str, port: u16) -> Self {
        Self {
            host,
            port,
            tls: TlsMode::Tls,
        }
    }

    const fn start_tls(host: &'static str, port: u16) -> Self {
        Self {
            host,
            port,
            tls: TlsMode::StartTls,
        }
    }

    fn to_config(self) -> ServerConfig {
        ServerConfig {
            host: self.host.to_string(),
            port: self.port,
            tls: self.tls,
            timeout_ms: crate::models::default_timeout_ms(),
        }
    }
}

fn preset(
    provider: &str,
    domains: &[&str],
    imap: ServerPreset,
    smtp: ServerPreset,
    auth_notes: &str,
) -> ProviderPreset {
    ProviderPreset {
        provider: provider.to_string(),
        domains: domains
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        imap: imap.to_config(),
        smtp: smtp.to_config(),
        auth_notes: auth_notes.to_string(),
    }
}
