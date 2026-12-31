//! TOML configuration: parse, validate, expand profiles. Fail loud.
//!
//! Rules:
//! - Unknown keys are errors (`deny_unknown_fields`): a typo must not
//!   silently disable a feature.
//! - Required fields have no defaults. Optional sections are `Option`.
//! - `Config::load` performs semantic validation beyond serde: non-empty
//!   binds/allowlist/upstreams, resolvable list sources, absolute paths.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    /// Semantic validation failure (empty required list, relative path,
    /// unknown profile/list name, nonsensical value).
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Fully validated runtime configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub filtering: FilteringConfig,
    pub upstreams: UpstreamsConfig,
    pub database: DatabaseConfig,
    #[serde(default, skip_serializing_if = "is_default_safe_search")]
    pub safe_search: SafeSearchConfig,
    #[serde(default, skip_serializing_if = "TlsConfig::is_default")]
    pub tls: TlsConfig,
    #[serde(default, skip_serializing_if = "CacheConfig::is_default")]
    pub cache: CacheConfig,
}

/// Answer cache. Freshness always follows the published TTLs; these
/// knobs only bound size and how long expired answers may be served
/// while a refresh runs (RFC 8767).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// Most answers kept (LRU beyond it; a 64 MB byte budget applies too).
    #[serde(default = "CacheConfig::default_max_entries")]
    pub max_entries: usize,
    /// Seconds past its TTL an answer may still be served (with TTL 30)
    /// while it is refreshed. 0 disables serving stale; at most 3 days.
    #[serde(default = "CacheConfig::default_serve_stale_secs")]
    pub serve_stale_secs: u64,
}

impl CacheConfig {
    const fn default_max_entries() -> usize {
        16_384
    }

    const fn default_serve_stale_secs() -> u64 {
        crate::cache::DEFAULT_SERVE_STALE_SECS
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.max_entries == 0 {
            return Err(ConfigError::Invalid(
                "cache.max_entries must be at least 1".into(),
            ));
        }
        if self.serve_stale_secs > crate::cache::MAX_SERVE_STALE_SECS {
            return Err(ConfigError::Invalid(format!(
                "cache.serve_stale_secs: {} exceeds the RFC 8767 bound of {} (3 days)",
                self.serve_stale_secs,
                crate::cache::MAX_SERVE_STALE_SECS
            )));
        }
        Ok(())
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: Self::default_max_entries(),
            serve_stale_secs: Self::default_serve_stale_secs(),
        }
    }
}

/// Extra trust anchors for every TLS connection the daemon makes
/// (upstreams and list downloads), on top of the public web PKI. For a
/// private resolver or list mirror with its own CA.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM files (absolute paths), each holding at least one certificate.
    #[serde(default)]
    pub extra_roots: Vec<PathBuf>,
}

impl TlsConfig {
    fn is_default(&self) -> bool {
        self.extra_roots.is_empty()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        match self.extra_roots.iter().find(|p| !p.is_absolute()) {
            Some(path) => Err(ConfigError::Invalid(format!(
                "tls.extra_roots: {} must be absolute",
                path.display()
            ))),
            None => Ok(()),
        }
    }
}

/// Read the `[tls] extra_roots` PEM files. A missing file, or one with
/// no certificate in it, is an error: a trust anchor the operator
/// configured must never be silently absent.
///
/// # Errors
///
/// [`ConfigError::Invalid`] naming the file and the reason.
pub fn read_extra_roots(
    tls: &TlsConfig,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ConfigError> {
    use rustls::pki_types::pem::PemObject;
    let mut out = Vec::new();
    for path in &tls.extra_roots {
        let certs = rustls::pki_types::CertificateDer::pem_file_iter(path)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| {
                ConfigError::Invalid(format!("tls.extra_roots: {}: {e}", path.display()))
            })?;
        if certs.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "tls.extra_roots: {}: no certificate found",
                path.display()
            )));
        }
        out.extend(certs);
    }
    Ok(out)
}

fn is_default_safe_search(s: &SafeSearchConfig) -> bool {
    !s.enabled && s.providers.is_empty()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Sockets to bind, v4 and v6 (e.g. `["0.0.0.0:53", "[::]:53"]`).
    pub bind: Vec<SocketAddr>,
    /// Client networks allowed to query. Everything else is refused.
    pub allow: Vec<IpNet>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FilteringConfig {
    /// Base profile expanding to named lists; `lists` adds to or —
    /// by reusing a name — overrides individual profile entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    #[serde(default)]
    pub lists: Vec<ListSource>,
    /// Directory holding downloaded list copies (absolute).
    pub list_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Minimal,
    Balanced,
    Strict,
}

/// What a list protects against. Declared in the config, never guessed
/// from a URL; `log`, `stats` and `explain` report by it.
///
/// Variants are in attribution order: a name on a threat list and on an
/// ad list counts as a threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListCategory {
    /// Malware, phishing, command and control.
    Threats,
    /// Encrypted resolvers and proxies that step around this filter.
    Bypass,
    /// Adult content.
    Adult,
    /// Ads and trackers.
    Ads,
}

impl ListCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Threats => "threats",
            Self::Bypass => "bypass",
            Self::Adult => "adult",
            Self::Ads => "ads",
        }
    }
}

/// One blocklist: a stable name plus where it comes from.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListSource {
    pub name: String,
    /// HTTPS URL to fetch; `None` for purely local lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Local file path (absolute); used instead of / as seed for `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<ListCategory>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamsConfig {
    /// Upstream resolver URLs: `https://…/dns-query` (`DoH`) or
    /// `quic://host[:port]` (`DoQ`). All are queried in parallel.
    pub servers: Vec<String>,
    /// Same URL forms, asked only when every one of `servers` fails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup: Vec<String>,
    /// Plain IPs used to resolve the upstream hostnames themselves.
    pub bootstrap: Vec<std::net::IpAddr>,
    /// Per-attempt timeout in milliseconds.
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `SQLite` file path (absolute). Parent directory must exist.
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SafeSearchConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Providers to force; empty + enabled = all supported providers.
    #[serde(default)]
    pub providers: Vec<String>,
}

impl Config {
    /// Read, parse, and validate. Any problem is an error — never a default.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::Read` if the file cannot be read,
    /// `ConfigError::Parse` on syntax errors, or `ConfigError::Invalid`
    /// on semantic violations.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read {
            path: path.to_path_buf(),
            source: e,
        })?;
        Self::from_toml(&text, path)
    }

    /// Parse + validate from a TOML string (used by `load` and `check`).
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::Parse` on TOML syntax errors,
    /// or `ConfigError::Invalid` on semantic violations.
    pub fn from_toml(text: &str, origin: &Path) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: origin.to_path_buf(),
            source: Box::new(e),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// The effective list set: profile expansion with `lists` overrides
    /// applied (same `name` replaces the profile entry). Ordered by
    /// category, lists without one last: the engine attributes a name to
    /// the first list that blocks it. Within a category, profile lists
    /// come first (profile order), then extras (config order).
    #[must_use]
    pub fn effective_lists(&self) -> Vec<ListSource> {
        let mut result: Vec<ListSource> =
            self.filtering.profile.map_or_else(Vec::new, Profile::lists);

        for extra in &self.filtering.lists {
            if let Some(pos) = result.iter().position(|l| l.name == extra.name) {
                result[pos] = extra.clone();
            } else {
                result.push(extra.clone());
            }
        }
        result.sort_by_key(|l| (l.category.is_none(), l.category));
        result
    }

    /// SHA-256 of the canonical serialized config, hex — for the heartbeat.
    ///
    /// # Stability caveat
    ///
    /// The hash is computed from the TOML re-serialization of the config
    /// struct. It is stable across runs with the same serde/toml version
    /// and struct layout, but may change on crate upgrades or field
    /// reordering. It is intended for runtime comparison (heartbeat vs.
    /// `explain`), not for long-term persistence.
    ///
    /// # Panics
    ///
    /// Panics if a validated `Config` cannot be serialized to TOML, which
    /// should never happen for a well-formed config.
    #[must_use]
    pub fn hash(&self) -> String {
        let canonical = toml::to_string(self)
            .expect("Config serialization should never fail on a validated config");
        let digest = Sha256::digest(canonical.as_bytes());
        hex_encode(&digest)
    }

    /// Trust anchors from `[tls] extra_roots`; see [`read_extra_roots`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] naming the file and the reason.
    pub fn extra_roots(
        &self,
    ) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ConfigError> {
        read_extra_roots(&self.tls)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        // server.bind non-empty
        if self.server.bind.is_empty() {
            return Err(ConfigError::Invalid(
                "server.bind: must not be empty".into(),
            ));
        }
        // server.allow non-empty
        if self.server.allow.is_empty() {
            return Err(ConfigError::Invalid(
                "server.allow: must not be empty".into(),
            ));
        }
        // upstreams.servers non-empty, each https:// or quic://
        if self.upstreams.servers.is_empty() {
            return Err(ConfigError::Invalid(
                "upstreams.servers: must not be empty".into(),
            ));
        }
        for (key, urls) in [
            ("servers", &self.upstreams.servers),
            ("backup", &self.upstreams.backup),
        ] {
            for s in urls {
                if !s.starts_with("https://") && !s.starts_with("quic://") {
                    return Err(ConfigError::Invalid(format!(
                        "upstreams.{key}: {s}: must use https:// or quic:// scheme"
                    )));
                }
            }
        }
        // upstreams.bootstrap non-empty
        if self.upstreams.bootstrap.is_empty() {
            return Err(ConfigError::Invalid(
                "upstreams.bootstrap: must not be empty".into(),
            ));
        }
        // timeout_ms in 100..=30000
        if !(100..=30_000).contains(&self.upstreams.timeout_ms) {
            return Err(ConfigError::Invalid(format!(
                "upstreams.timeout_ms: {} is not in 100..=30000",
                self.upstreams.timeout_ms
            )));
        }
        // database.path absolute
        if !self.database.path.is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "database.path: {} must be absolute",
                self.database.path.display()
            )));
        }
        // filtering.list_dir absolute
        if !self.filtering.list_dir.is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "filtering.list_dir: {} must be absolute",
                self.filtering.list_dir.display()
            )));
        }
        self.tls.validate()?;
        self.cache.validate()?;
        crate::safesearch::validate_providers(&self.safe_search.providers)
            .map_err(|e| ConfigError::Invalid(format!("safe_search.providers: {e}")))?;
        // filtering must yield at least one effective list
        let effective = self.effective_lists();
        if effective.is_empty() {
            return Err(ConfigError::Invalid(
                "filtering: must have at least one list (set profile or lists)".into(),
            ));
        }
        // List names must be unique and non-empty. Reusing a PROFILE list
        // name is the documented override mechanism, but two entries in
        // `filtering.lists` sharing a name would silently drop one — check
        // the raw extras, not the post-override effective set.
        let mut seen = std::collections::HashSet::new();
        for ls in &self.filtering.lists {
            if ls.name.is_empty() {
                return Err(ConfigError::Invalid(
                    "filtering.lists: a list has an empty name".into(),
                ));
            }
            if !seen.insert(&ls.name) {
                return Err(ConfigError::Invalid(format!(
                    "filtering.lists: duplicate list name '{}'",
                    ls.name
                )));
            }
        }
        // validate each list source
        for ls in &effective {
            if ls.url.is_none() && ls.path.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "filtering.lists: '{}' has neither url nor path",
                    ls.name
                )));
            }
            if let Some(url) = &ls.url
                && !url.starts_with("https://")
            {
                return Err(ConfigError::Invalid(format!(
                    "filtering.lists: '{}' url '{}' must use https://",
                    ls.name, url
                )));
            }
            if let Some(path) = &ls.path
                && !path.is_absolute()
            {
                return Err(ConfigError::Invalid(format!(
                    "filtering.lists: '{}' path {} must be absolute",
                    ls.name,
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

impl Profile {
    /// The named lists this profile expands to (hagezi tiers). Every
    /// profile carries a threat list sized to it: ad blocking alone does
    /// not stop malware or phishing.
    #[must_use]
    pub fn lists(self) -> Vec<ListSource> {
        use ListCategory::{Ads, Bypass, Threats};
        match self {
            Self::Minimal => vec![
                hagezi("hagezi-tif-mini", "tif.mini", Threats),
                hagezi("hagezi-light", "light", Ads),
            ],
            Self::Balanced => vec![
                hagezi("hagezi-tif-medium", "tif.medium", Threats),
                hagezi("hagezi-pro", "pro", Ads),
            ],
            Self::Strict => vec![
                hagezi("hagezi-tif", "tif", Threats),
                hagezi("hagezi-doh", "doh", Bypass),
                hagezi("hagezi-pro", "pro", Ads),
            ],
        }
    }
}

fn hagezi(name: &str, file: &str, category: ListCategory) -> ListSource {
    ListSource {
        name: name.into(),
        url: Some(format!(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/{file}.txt"
        )),
        path: None,
        category: Some(category),
    }
}

/// Render a commented starter config for `sumidero init --profile <p>`.
///
/// The returned TOML is fully commented and round-trips through
/// `Config::from_toml` for every profile.
#[must_use]
pub fn starter_config(profile: Profile) -> String {
    let profile_name = match profile {
        Profile::Minimal => "minimal",
        Profile::Balanced => "balanced",
        Profile::Strict => "strict",
    };
    format!(
        r#"# sumidero configuration
# Generated for profile: {profile_name}
# See DESIGN.md for details.

[server]
# Sockets to bind (v4 + v6).
bind = ["0.0.0.0:53", "[::]:53"]
# Client networks allowed to query; everything else is refused.
allow = ["192.168.0.0/16", "127.0.0.0/8", "::1/128"]

[filtering]
# Base profile: minimal, balanced, or strict.
# Each profile is an ad list plus a threat list of matching size (hagezi
# tiers); strict also blocks the encrypted resolvers that bypass this one.
profile = "{profile_name}"
# Additional or overriding lists:
# [[filtering.lists]]
# name = "my-custom-list"
# url = "https://example.com/list.txt"
# category = "ads"  # or "threats", "bypass", "adult"
# Directory for downloaded list copies (must be absolute).
list_dir = "/var/lib/sumidero/lists"

[upstreams]
# DoH / DoQ upstream resolvers, queried in parallel; the first answer
# wins. Resolvers that refuse malicious names do not refuse the same ones,
# so with several here a name passes whenever one that allows it is first.
servers = ["https://security.cloudflare-dns.com/dns-query"]
# Asked only when every server above fails.
backup = ["https://dns.quad9.net/dns-query"]
# Plain IPs for bootstrapping upstream hostname resolution.
bootstrap = ["1.1.1.1", "9.9.9.9"]
# Per-attempt timeout in milliseconds (100..=30000).
timeout_ms = 3000

[database]
# SQLite file for query log and stats (must be absolute).
path = "/var/lib/sumidero/sumidero.sqlite"

# Answer cache. Freshness always follows the published TTLs.
# [cache]
# max_entries = 16384
# How long past its TTL an answer may be served (TTL 30) while it is
# refreshed; 0 disables serving stale, at most 259200 (3 days).
# serve_stale_secs = 43200
"#
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        write!(s, "{b:02x}").expect("writing to String never fails");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> String {
        r#"
[server]
bind = ["0.0.0.0:53", "[::]:53"]
allow = ["192.168.0.0/16", "127.0.0.0/8"]

[filtering]
profile = "balanced"
list_dir = "/var/lib/sumidero/lists"

[upstreams]
servers = ["https://dns.cloudflare.com/dns-query"]
bootstrap = ["1.1.1.1"]
timeout_ms = 3000

[database]
path = "/var/lib/sumidero/sumidero.sqlite"
"#
        .into()
    }

    fn origin() -> PathBuf {
        PathBuf::from("/etc/sumidero/config.toml")
    }

    #[test]
    fn parse_valid_config() {
        let cfg = Config::from_toml(&valid_toml(), &origin()).unwrap();
        assert_eq!(cfg.server.bind.len(), 2);
        assert_eq!(cfg.upstreams.timeout_ms, 3000);
    }

    #[test]
    fn parse_error_has_path_context() {
        let err = Config::from_toml("not valid toml {{", &origin()).unwrap_err();
        match err {
            ConfigError::Parse { path, .. } => {
                assert_eq!(path, origin());
            }
            other => panic!("expected Parse, got {other}"),
        }
    }

    #[test]
    fn unknown_key_rejected() {
        let toml = valid_toml() + "\n[extra_section]\nfoo = 1\n";
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn empty_bind_rejected() {
        let toml = valid_toml().replace(r#"bind = ["0.0.0.0:53", "[::]:53"]"#, "bind = []");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("bind"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn empty_allow_rejected() {
        let toml =
            valid_toml().replace(r#"allow = ["192.168.0.0/16", "127.0.0.0/8"]"#, "allow = []");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("allow"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn empty_servers_rejected() {
        let toml = valid_toml().replace(
            r#"servers = ["https://dns.cloudflare.com/dns-query"]"#,
            "servers = []",
        );
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("servers"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn bad_upstream_scheme_rejected() {
        let toml = valid_toml().replace(
            "https://dns.cloudflare.com/dns-query",
            "http://dns.cloudflare.com/dns-query",
        );
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => {
                assert!(msg.contains("https://") || msg.contains("quic://"), "{msg}");
            }
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn quic_upstream_accepted() {
        let toml = valid_toml().replace(
            "https://dns.cloudflare.com/dns-query",
            "quic://dns.example.com",
        );
        Config::from_toml(&toml, &origin()).unwrap();
    }

    #[test]
    fn empty_bootstrap_rejected() {
        let toml = valid_toml().replace(r#"bootstrap = ["1.1.1.1"]"#, "bootstrap = []");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("bootstrap"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn timeout_too_low_rejected() {
        let toml = valid_toml().replace("timeout_ms = 3000", "timeout_ms = 50");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("timeout_ms"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn timeout_too_high_rejected() {
        let toml = valid_toml().replace("timeout_ms = 3000", "timeout_ms = 99999");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("timeout_ms"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn relative_db_path_rejected() {
        let toml = valid_toml().replace(
            r#"path = "/var/lib/sumidero/sumidero.sqlite""#,
            r#"path = "relative/sumidero.sqlite""#,
        );
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("database.path"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn relative_list_dir_rejected() {
        let toml = valid_toml().replace(
            r#"list_dir = "/var/lib/sumidero/lists""#,
            r#"list_dir = "lists""#,
        );
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("list_dir"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn no_profile_no_lists_rejected() {
        let toml = valid_toml().replace("profile = \"balanced\"", "");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("filtering"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn list_without_url_or_path_rejected() {
        let toml = valid_toml().replace("profile = \"balanced\"", "")
            + "\n[[filtering.lists]]\nname = \"broken\"\n";
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("broken"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn list_with_http_url_rejected() {
        let toml = valid_toml().replace("profile = \"balanced\"", "")
            + "\n[[filtering.lists]]\nname = \"bad\"\nurl = \"http://example.com/list.txt\"\n";
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => {
                assert!(msg.contains("https://"), "{msg}");
            }
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn list_with_relative_path_rejected() {
        let toml = valid_toml().replace("profile = \"balanced\"", "")
            + "\n[[filtering.lists]]\nname = \"local\"\npath = \"relative/list.txt\"\n";
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        match err {
            ConfigError::Invalid(msg) => assert!(msg.contains("absolute"), "{msg}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn list_with_path_only_valid() {
        let toml = valid_toml().replace("profile = \"balanced\"", "")
            + "\n[[filtering.lists]]\nname = \"local\"\npath = \"/etc/sumidero/my.txt\"\n";
        Config::from_toml(&toml, &origin()).unwrap();
    }

    fn names(lists: &[ListSource]) -> Vec<&str> {
        lists.iter().map(|l| l.name.as_str()).collect()
    }

    #[test]
    fn every_profile_blocks_threats_and_ads() {
        for (profile, expected) in [
            (Profile::Minimal, &["hagezi-tif-mini", "hagezi-light"][..]),
            (Profile::Balanced, &["hagezi-tif-medium", "hagezi-pro"]),
            (Profile::Strict, &["hagezi-tif", "hagezi-doh", "hagezi-pro"]),
        ] {
            let lists = profile.lists();
            assert_eq!(names(&lists), expected);
            assert_eq!(lists[0].category, Some(ListCategory::Threats));
        }
    }

    #[test]
    fn effective_lists_override_replaces_and_takes_its_category() {
        let toml = valid_toml().replace("profile = \"balanced\"", "profile = \"strict\"")
            + r#"
[[filtering.lists]]
name = "hagezi-pro"
url = "https://example.com/custom-pro.txt"
category = "ads"
"#;
        let cfg = Config::from_toml(&toml, &origin()).unwrap();
        let effective = cfg.effective_lists();
        assert_eq!(
            names(&effective),
            ["hagezi-tif", "hagezi-doh", "hagezi-pro"]
        );
        assert_eq!(
            effective[2].url.as_deref(),
            Some("https://example.com/custom-pro.txt")
        );
    }

    #[test]
    fn effective_lists_go_by_category_and_uncategorized_last() {
        let toml = valid_toml()
            + r#"
[[filtering.lists]]
name = "mine"
url = "https://example.com/mine.txt"
[[filtering.lists]]
name = "more-threats"
url = "https://example.com/threats.txt"
category = "threats"
"#;
        let cfg = Config::from_toml(&toml, &origin()).unwrap();
        assert_eq!(
            names(&cfg.effective_lists()),
            ["hagezi-tif-medium", "more-threats", "hagezi-pro", "mine"]
        );
    }

    #[test]
    fn unknown_category_is_an_error() {
        let toml = valid_toml()
            + "\n[[filtering.lists]]\nname = \"x\"\nurl = \"https://example.com/x\"\ncategory = \"malware\"\n";
        assert!(Config::from_toml(&toml, &origin()).is_err());
    }

    #[test]
    fn hash_deterministic() {
        let cfg = Config::from_toml(&valid_toml(), &origin()).unwrap();
        let h1 = cfg.hash();
        let h2 = cfg.hash();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex
    }

    #[test]
    fn hash_changes_with_config() {
        let cfg1 = Config::from_toml(&valid_toml(), &origin()).unwrap();
        let toml2 = valid_toml().replace("timeout_ms = 3000", "timeout_ms = 5000");
        let cfg2 = Config::from_toml(&toml2, &origin()).unwrap();
        assert_ne!(cfg1.hash(), cfg2.hash());
    }

    #[test]
    fn starter_config_roundtrips_all_profiles() {
        for profile in [Profile::Minimal, Profile::Balanced, Profile::Strict] {
            let text = starter_config(profile);
            let cfg = Config::from_toml(&text, &origin())
                .unwrap_or_else(|e| panic!("starter_config({profile:?}) failed: {e}"));
            assert_eq!(cfg.filtering.profile, Some(profile));
            assert_eq!(cfg.server.bind.len(), 2);
            assert_eq!(cfg.server.allow.len(), 3);
            assert_eq!(cfg.upstreams.servers.len(), 1);
            assert_eq!(cfg.upstreams.backup.len(), 1);
            assert_eq!(cfg.upstreams.bootstrap.len(), 2);
            assert_eq!(cfg.upstreams.timeout_ms, 3000);
        }
    }

    #[test]
    fn safe_search_defaults_when_absent() {
        let cfg = Config::from_toml(&valid_toml(), &origin()).unwrap();
        assert!(!cfg.safe_search.enabled);
        assert_eq!(cfg.safe_search.providers, [] as [String; 0]);
    }

    #[test]
    fn load_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, valid_toml()).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.upstreams.timeout_ms, 3000);
    }

    #[test]
    fn load_missing_file_is_read_error() {
        let err = Config::load(std::path::Path::new("/nonexistent/config.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    #[test]
    fn empty_allow_in_config_error_message_names_key() {
        let toml =
            valid_toml().replace(r#"allow = ["192.168.0.0/16", "127.0.0.0/8"]"#, "allow = []");
        let err = Config::from_toml(&toml, &origin()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("allow"), "error should name the key: {msg}");
    }

    #[test]
    fn duplicate_list_names_rejected() {
        let toml = r#"
[server]
bind = ["127.0.0.1:53"]
allow = ["127.0.0.0/8"]
[filtering]
list_dir = "/var/lib/s"
[[filtering.lists]]
name = "dup"
url = "https://a.example/l.txt"
[[filtering.lists]]
name = "dup"
url = "https://b.example/l.txt"
[upstreams]
servers = ["https://dns.example/dns-query"]
bootstrap = ["1.1.1.1"]
timeout_ms = 3000
[database]
path = "/var/lib/s.sqlite"
"#;
        let err = Config::from_toml(toml, std::path::Path::new("t")).unwrap_err();
        assert!(err.to_string().contains("duplicate list name"), "{err}");
    }

    #[test]
    fn empty_list_name_rejected() {
        let toml = r#"
[server]
bind = ["127.0.0.1:53"]
allow = ["127.0.0.0/8"]
[filtering]
list_dir = "/var/lib/s"
[[filtering.lists]]
name = ""
url = "https://a.example/l.txt"
[upstreams]
servers = ["https://dns.example/dns-query"]
bootstrap = ["1.1.1.1"]
timeout_ms = 3000
[database]
path = "/var/lib/s.sqlite"
"#;
        let err = Config::from_toml(toml, std::path::Path::new("t")).unwrap_err();
        assert!(err.to_string().contains("empty name"), "{err}");
    }
}
