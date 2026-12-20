use crate::policy::extract_validated_hostname;
use hyper::header::{HeaderName, HeaderValue};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    sign::CertifiedKey,
};
use serde::Deserialize;
use std::{collections::HashMap, fs, net::SocketAddr, sync::Arc};
use zeroize::Zeroizing;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Deserialize, Clone, Copy)]
pub struct LimitsConfig {
    #[serde(default = "default_max_conns")]
    pub max_concurrent_conns: usize,
    #[serde(default = "default_backlog")]
    pub listen_backlog: i32,
    #[serde(default = "default_handshake_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_upstream_secs")]
    pub upstream_header_timeout_secs: u64,
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_conns: default_max_conns(),
            listen_backlog: default_backlog(),
            handshake_timeout_secs: default_handshake_secs(),
            upstream_header_timeout_secs: default_upstream_secs(),
            max_body_bytes: default_max_body(),
        }
    }
}

fn default_max_conns() -> usize {
    49_151
}
fn default_backlog() -> i32 {
    4096
}
fn default_handshake_secs() -> u64 {
    5
}
fn default_upstream_secs() -> u64 {
    30
}
fn default_max_body() -> usize {
    10 * 1024 * 1024
}

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    Inject,
    Passthrough,
}

fn default_auth_mode() -> AuthMode {
    AuthMode::Inject
}

fn default_true() -> bool {
    true
}

pub fn is_blocked_domain(host: &str, blocked: &[String]) -> bool {
    blocked.iter().any(|pat| match pat.strip_prefix("*.") {
        Some(base) => host == base || host.ends_with(&format!(".{base}")),
        None => host == pat,
    })
}

#[derive(Deserialize)]
pub struct ListenConfig {
    pub interface: String,
    pub addr: SocketAddr,
}

#[derive(Deserialize)]
struct ConfigFile {
    #[serde(default)]
    limits: LimitsConfig,
    #[serde(default)]
    blocked_domains: Vec<String>,
    listen: Vec<ListenConfig>,
    provider: Vec<ProviderConfig>,
}

struct ProviderEntry {
    #[serde(default = "default_true")]
    require_auth_header: bool,
    // retain existing host, auth mode, canary/inject options, paths, and extra headers
}

#[derive(Deserialize)]
struct ProviderConfig {
    host: String,
    #[serde(default = "default_auth_mode")]
    auth_mode: AuthMode,
    #[serde(default = "default_true")]
    require_auth_header: bool,
    canary_header: Option<String>,
    canary_token: Option<String>,
    inject_header: Option<String>,
    inject_value: Option<String>,
    allowed_paths: Vec<String>,
    #[serde(default)]
    extra_headers: HashMap<String, String>,
}

pub struct ProviderRule {
    pub auth_mode: AuthMode,
    pub require_auth_header: bool,
    pub canary_header: Option<String>,
    pub canary_token: Option<Zeroizing<String>>,
    pub inject_header: Option<HeaderName>,
    pub inject_value: Option<Zeroizing<String>>,
    pub allowed_paths: Vec<String>,
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
}

pub fn load_config_and_certs(
    config_path: &str,
    cert_dir: &str,
) -> Result<
    (
        LimitsConfig,
        Vec<ListenConfig>,
        HashMap<String, ProviderRule>,
        HashMap<String, Arc<CertifiedKey>>,
    ),
    BoxError,
> {
    let raw = fs::read_to_string(config_path)?;
    let parsed: ConfigFile = toml::from_str(&raw)?;
    if parsed.limits.max_concurrent_conns == 0 || parsed.limits.listen_backlog <= 0 {
        return Err("Invalid [limits]: max_concurrent_conns and listen_backlog must be > 0".into());
    }
    if parsed.listen.is_empty() || parsed.provider.is_empty() {
        return Err("providers.toml must define at least one [[listen]] and [[provider]]".into());
    }

    let mut rules = HashMap::new();
    let mut certs = HashMap::new();

    // Maybe goes here
    let mut denied = Vec::new();
    for entry in &cfg.parsed.blocked_domains {
        let norm = entry.trim().to_ascii_lowercase();
        let base = norm.strip_prefix("*.").unwrap_or(&norm);
        extract_validated_hostname(base).ok_or("bad blocked domain")?;
        denied.push(norm);
    }
    // End
    for p in parsed.provider {
        let host = extract_validated_hostname(&p.host)
            .ok_or_else(|| format!("Invalid provider host: {}", p.host))?
            .to_ascii_lowercase();

        let crt_path = format!("{cert_dir}/{host}.crt");
        let key_path = format!("{cert_dir}/{host}.key");
        let cert_chain =
            CertificateDer::pem_file_iter(&crt_path)?.collect::<Result<Vec<_>, _>>()?;
        let priv_key = PrivateKeyDer::from_pem_file(&key_path)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key)?;
        certs.insert(
            host.clone(),
            Arc::new(CertifiedKey::new(cert_chain, signing_key)),
        );

        let (canary_header, canary_token, inject_header, inject_value) = match p.auth_mode {
            AuthMode::Inject => {
                let ch = p
                    .canary_header
                    .ok_or_else(|| format!("{host}: missing canary_header"))?
                    .to_ascii_lowercase();
                let ct = Zeroizing::new(
                    p.canary_token
                        .ok_or_else(|| format!("{host}: missing canary_token"))?,
                );
                let ih_raw = p
                    .inject_header
                    .ok_or_else(|| format!("{host}: missing inject_header"))?
                    .to_ascii_lowercase();
                let ih = HeaderName::from_bytes(ih_raw.as_bytes())?;
                let iv = Zeroizing::new(
                    p.inject_value
                        .ok_or_else(|| format!("{host}: missing inject_value"))?,
                );
                (Some(ch), Some(ct), Some(ih), Some(iv))
            }
            AuthMode::Passthrough => (None, None, None, None),
        };

        let mut extra_headers = Vec::with_capacity(p.extra_headers.len());
        for (k, v) in p.extra_headers {
            extra_headers.push((
                HeaderName::from_bytes(k.as_bytes())?,
                HeaderValue::from_str(&v)?,
            ));
        }

        rules.insert(
            host,
            ProviderRule {
                auth_mode: p.auth_mode,
                require_auth_header: p.require_auth_header,
                canary_header,
                canary_token,
                inject_header,
                inject_value,
                allowed_paths: p.allowed_paths,
                extra_headers,
            },
        );
    }

    Ok((parsed.limits, parsed.listen, rules, certs))
}

// pub fn host_in_denylist(target: &str, patterns: &[String]) -> bool {
//     patterns.iter().any(|entry| match entry.strip_prefix("*.") {
//         Some(base) => target == base || target.ends_with(&format!(".{base}")),
//         None => target == entry,
//     })
// }
// pub fn domain_denied(target: &str, patterns: &[String]) -> bool {
//     patterns.iter().any(|pat| match pat.strip_prefix("*.") {
//         Some(base) => target == base || target.ends_with(&format!(".{base}")),
//         None => target == pat,
//     })
// }
fn check_denylist(target: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|entry| match entry.strip_prefix("*.") {
        Some(base) => target == base || target.ends_with(&format!(".{base}")),
        None => target == entry,
    })
}
pub fn is_denied_host(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| match p.strip_prefix("*.") {
        Some(root) => host == root || host.ends_with(&format!(".{root}")),
        None => host == p,
    })
}

fn default_true() -> bool {
    true
}

pub fn is_blocked_domain(host: &str, blocked: &[String]) -> bool {
    blocked
        .iter()
        .any(|pattern| match pattern.strip_prefix("*.") {
            Some(base) => host == base || host.ends_with(&format!(".{base}")),
            None => host == pattern,
        })
}
