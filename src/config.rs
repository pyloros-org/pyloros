//! Configuration parsing and management

use serde::{Deserialize, Deserializer, Serialize};
use std::path::Path;

use crate::error::{Error, Result};

/// Main configuration structure
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    /// Proxy settings
    #[serde(default)]
    pub proxy: ProxyConfig,

    /// Logging settings
    #[serde(default)]
    pub logging: LoggingConfig,

    /// Allowlist rules
    #[serde(default)]
    pub rules: Vec<Rule>,

    /// Credential injection entries
    #[serde(default)]
    pub credentials: Vec<Credential>,

    /// Approvals feature (opt-in). When present, enables the agent API at
    /// `https://pyloros.internal/` and binds a dashboard listener.
    #[serde(default)]
    pub approvals: Option<ApprovalsConfig>,
}

/// Configuration for the approvals feature.
///
/// Both fields are required when the `[approvals]` section is present.
/// Without the section, the feature is disabled: the agent API returns 404
/// and no dashboard listener is bound.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsConfig {
    /// Path to the permanent-rules file TOML file where permanent approvals are persisted.
    pub permanent_rules_file: String,

    /// Address to bind the dashboard listener (plain HTTP).
    /// MUST be an address the sandbox cannot reach — the dashboard has no
    /// built-in authentication; bind isolation is the trust boundary.
    pub dashboard_bind: String,
}

/// Local credential configuration for header-type credentials.
#[derive(Debug, Clone, Serialize)]
pub enum LocalHeaderConfig {
    /// Local value from env var (resolved at startup)
    Value(String),
    /// Proxy generates a random value at startup
    Generated { env_name: Option<String> },
}

/// Local credential configuration for AWS SigV4 credentials.
#[derive(Debug, Clone, Serialize)]
pub enum LocalSigV4Config {
    /// Local credentials from env vars (resolved at startup)
    Explicit {
        access_key_id: String,
        secret_access_key: String,
    },
    /// Proxy generates fake AWS credentials at startup
    Generated {
        access_key_id_env_name: Option<String>,
        secret_access_key_env_name: Option<String>,
    },
}

/// A credential to inject into matching outgoing requests.
///
/// Two variants:
/// - `Header`: injects/overwrites a single HTTP header (original behavior)
/// - `AwsSigV4`: re-signs the request with real AWS credentials via SigV4
#[derive(Debug, Clone, Serialize)]
pub enum Credential {
    Header {
        url: String,
        header: String,
        value: String,
        local: LocalHeaderConfig,
    },
    AwsSigV4 {
        url: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        local: LocalSigV4Config,
    },
}

impl Credential {
    /// The URL pattern for this credential.
    pub fn url(&self) -> &str {
        match self {
            Credential::Header { url, .. } => url,
            Credential::AwsSigV4 { url, .. } => url,
        }
    }
}

/// Raw struct for deserializing credentials from TOML.
/// Detects variant from optional `type` field (default: "header").
#[derive(Deserialize)]
struct CredentialRaw {
    url: String,
    #[serde(default)]
    r#type: Option<String>,
    // header fields
    header: Option<String>,
    value: Option<String>,
    // aws-sigv4 fields
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    // local credential fields
    local_value: Option<String>,
    local_generated: Option<bool>,
    local_env_name: Option<String>,
    local_access_key_id: Option<String>,
    local_secret_access_key: Option<String>,
    local_access_key_id_env_name: Option<String>,
    local_secret_access_key_env_name: Option<String>,
}

impl<'de> Deserialize<'de> for Credential {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = CredentialRaw::deserialize(deserializer)?;
        let cred_type = raw.r#type.as_deref().unwrap_or("header");
        match cred_type {
            "header" => {
                let header = raw.header.ok_or_else(|| {
                    serde::de::Error::custom("header credential requires `header` field")
                })?;
                let value = raw.value.ok_or_else(|| {
                    serde::de::Error::custom("header credential requires `value` field")
                })?;

                // Parse local credential config
                let local = match (raw.local_value, raw.local_generated) {
                    (Some(_), Some(true)) => {
                        return Err(serde::de::Error::custom(
                            "local_value and local_generated are mutually exclusive",
                        ));
                    }
                    (Some(v), _) => LocalHeaderConfig::Value(v),
                    (None, Some(true)) => LocalHeaderConfig::Generated {
                        env_name: raw.local_env_name,
                    },
                    (None, _) => {
                        return Err(serde::de::Error::custom(
                            "header credential requires local_value or local_generated",
                        ));
                    }
                };

                Ok(Credential::Header {
                    url: raw.url,
                    header,
                    value,
                    local,
                })
            }
            "aws-sigv4" => {
                let access_key_id = raw.access_key_id.ok_or_else(|| {
                    serde::de::Error::custom("aws-sigv4 credential requires `access_key_id` field")
                })?;
                let secret_access_key = raw.secret_access_key.ok_or_else(|| {
                    serde::de::Error::custom(
                        "aws-sigv4 credential requires `secret_access_key` field",
                    )
                })?;

                // Parse local credential config
                let has_local_explicit =
                    raw.local_access_key_id.is_some() || raw.local_secret_access_key.is_some();
                let local = match (has_local_explicit, raw.local_generated) {
                    (true, Some(true)) => {
                        return Err(serde::de::Error::custom(
                            "local_access_key_id/local_secret_access_key and local_generated are mutually exclusive",
                        ));
                    }
                    (true, _) => {
                        let local_akid = raw.local_access_key_id.ok_or_else(|| {
                            serde::de::Error::custom(
                                "both local_access_key_id and local_secret_access_key must be set",
                            )
                        })?;
                        let local_sak = raw.local_secret_access_key.ok_or_else(|| {
                            serde::de::Error::custom(
                                "both local_access_key_id and local_secret_access_key must be set",
                            )
                        })?;
                        LocalSigV4Config::Explicit {
                            access_key_id: local_akid,
                            secret_access_key: local_sak,
                        }
                    }
                    (false, Some(true)) => LocalSigV4Config::Generated {
                        access_key_id_env_name: raw.local_access_key_id_env_name,
                        secret_access_key_env_name: raw.local_secret_access_key_env_name,
                    },
                    (false, _) => {
                        return Err(serde::de::Error::custom(
                            "aws-sigv4 credential requires local credentials (local_access_key_id + local_secret_access_key, or local_generated = true)",
                        ));
                    }
                };

                Ok(Credential::AwsSigV4 {
                    url: raw.url,
                    access_key_id,
                    secret_access_key,
                    session_token: raw.session_token,
                    local,
                })
            }
            other => Err(serde::de::Error::custom(format!(
                "unknown credential type {:?} — must be \"header\" or \"aws-sigv4\"",
                other
            ))),
        }
    }
}

/// Proxy-specific configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProxyConfig {
    /// Address to bind the proxy server
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// Path to CA certificate for MITM
    pub ca_cert: Option<String>,

    /// Path to CA private key for MITM
    pub ca_key: Option<String>,

    /// Username for proxy authentication (HTTP Basic)
    #[serde(default)]
    pub auth_username: Option<String>,

    /// Password for proxy authentication (supports `${ENV_VAR}` placeholders)
    #[serde(default)]
    pub auth_password: Option<String>,

    /// Override upstream port for all CONNECT forwards (testing only)
    #[serde(default)]
    pub upstream_override_port: Option<u16>,

    /// Path to PEM CA cert to trust for upstream TLS (testing only)
    #[serde(default)]
    pub upstream_tls_ca: Option<String>,

    /// Address to bind the direct HTTPS listener (optional).
    /// When set, the proxy accepts raw TLS connections (not proxy protocol)
    /// and uses SNI to determine the target hostname.
    #[serde(default)]
    pub direct_https_bind: Option<String>,

    /// Address to bind the direct HTTP listener (optional).
    /// When set, the proxy accepts plain HTTP connections (not proxy protocol)
    /// and uses the `Host` header to determine the target hostname.
    #[serde(default)]
    pub direct_http_bind: Option<String>,

    /// Permissive mode: allow unmatched requests through while logging them
    /// as "request_permitted" for traffic discovery. Default: false.
    #[serde(default)]
    pub permissive: bool,

    /// Path to write generated local credentials as KEY=value env file
    #[serde(default)]
    pub generated_secrets_file: Option<String>,

    /// TTL (seconds) for redirect-whitelist entries. See `allow_redirects` on rules.
    #[serde(default = "default_redirect_whitelist_ttl_secs")]
    pub redirect_whitelist_ttl_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            ca_cert: None,
            ca_key: None,
            auth_username: None,
            auth_password: None,
            upstream_override_port: None,
            upstream_tls_ca: None,
            direct_https_bind: None,
            direct_http_bind: None,
            permissive: false,
            generated_secrets_file: None,
            redirect_whitelist_ttl_secs: default_redirect_whitelist_ttl_secs(),
        }
    }
}

fn default_bind_address() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_redirect_whitelist_ttl_secs() -> u64 {
    60
}

/// Logging configuration
#[derive(Debug, Clone, Serialize)]
pub struct LoggingConfig {
    /// Log level (error, warn, info, debug, trace)
    pub level: String,

    /// Whether to log allowed requests
    pub log_allowed_requests: bool,

    /// Whether to log blocked requests
    pub log_blocked_requests: bool,

    /// Optional path to structured JSONL audit log file
    pub audit_log: Option<String>,

    /// Maximum bytes to capture per body for log_body rules (default 1 MB)
    pub max_body_log_size: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            log_allowed_requests: true,
            log_blocked_requests: true,
            audit_log: None,
            max_body_log_size: 1_048_576,
        }
    }
}

/// Helper for deserializing `log_requests` as either a bool or a table.
#[derive(Deserialize)]
#[serde(untagged)]
enum LogRequestsValue {
    Bool(bool),
    Table {
        #[serde(default = "default_true")]
        allowed: bool,
        #[serde(default = "default_true")]
        blocked: bool,
    },
}

fn default_true() -> bool {
    true
}

/// Raw helper struct for deserializing LoggingConfig from TOML.
#[derive(Deserialize)]
struct LoggingConfigRaw {
    #[serde(default = "default_log_level")]
    level: String,
    #[serde(default)]
    log_requests: Option<LogRequestsValue>,
    #[serde(default)]
    audit_log: Option<String>,
    #[serde(default = "default_max_body_log_size")]
    max_body_log_size: usize,
}

fn default_max_body_log_size() -> usize {
    1_048_576
}

fn default_log_level() -> String {
    "info".to_string()
}

impl<'de> Deserialize<'de> for LoggingConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = LoggingConfigRaw::deserialize(deserializer)?;
        let (log_allowed, log_blocked) = match raw.log_requests {
            None => (true, true),
            Some(LogRequestsValue::Bool(b)) => (b, b),
            Some(LogRequestsValue::Table { allowed, blocked }) => (allowed, blocked),
        };
        Ok(LoggingConfig {
            level: raw.level,
            log_allowed_requests: log_allowed,
            log_blocked_requests: log_blocked,
            audit_log: raw.audit_log,
            max_body_log_size: raw.max_body_log_size,
        })
    }
}

/// A single allowlist rule
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Rule {
    /// HTTP method to match (or "*" for any). Required for HTTP rules, absent for git rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// URL pattern to match (supports wildcards)
    pub url: String,

    /// Whether this rule applies to WebSocket connections
    #[serde(default, skip_serializing_if = "is_false")]
    pub websocket: bool,

    /// Git operation: "fetch", "push", or "*". Mutually exclusive with `method`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,

    /// Branch patterns for git push restriction. Only valid with git = "push" or git = "*".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches: Option<Vec<String>>,

    /// URL patterns for redirect targets that should be temporarily whitelisted
    /// when a rule-matched request returns a 3xx response with a matching `Location`.
    /// Use `["*"]` to accept any redirect target. Empty/omitted = redirects not followed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_redirects: Vec<String>,

    /// Log request and response bodies in the audit log when this rule matches.
    #[serde(default, skip_serializing_if = "is_false")]
    pub log_body: bool,
}

#[inline]
fn is_false(b: &bool) -> bool {
    !*b
}

impl Rule {
    /// Validate this rule for internal consistency. Used both during
    /// TOML parsing (via `Config::validate_rule`) and on rules submitted
    /// to the approvals API, where a Rule may arrive deserialized from
    /// JSON without a surrounding [[rules]] index.
    pub fn validate(&self) -> Result<()> {
        match (&self.method, &self.git) {
            (Some(_), Some(_)) => {
                return Err(Error::config(
                    "cannot have both `method` and `git` — use one or the other",
                ));
            }
            (None, None) => {
                return Err(Error::config("must have either `method` or `git`"));
            }
            _ => {}
        }

        if self.websocket && self.git.is_some() {
            return Err(Error::config(
                "`websocket` and `git` are mutually exclusive",
            ));
        }

        if let Some(ref git) = self.git {
            match git.as_str() {
                "fetch" | "push" | "*" => {}
                other => {
                    return Err(Error::config(format!(
                        "invalid `git` value {:?} — must be \"fetch\", \"push\", or \"*\"",
                        other
                    )));
                }
            }
            if self.branches.is_some() && git == "fetch" {
                return Err(Error::config(
                    "`branches` is only valid with `git = \"push\"` or `git = \"*\"`",
                ));
            }
        }

        if self.branches.is_some() && self.git.is_none() {
            return Err(Error::config("`branches` is only valid on git rules"));
        }

        // Validate redirect URL patterns. Bare "*" is a shorthand for "any URL"
        // and does not need to parse as a UrlPattern.
        {
            use crate::filter::matcher::UrlPattern;
            for (j, pattern) in self.allow_redirects.iter().enumerate() {
                if pattern == "*" {
                    continue;
                }
                UrlPattern::new(pattern).map_err(|e| {
                    Error::config(format!(
                        "allow_redirects pattern #{} ({:?}) invalid: {}",
                        j + 1,
                        pattern,
                        e
                    ))
                })?;
            }
        }

        // Validate branch patterns: bare "!" (empty after prefix strip) is an error
        if let Some(ref branches) = self.branches {
            for (j, pattern) in branches.iter().enumerate() {
                if pattern == "!" {
                    return Err(Error::config(format!(
                        "branch pattern #{} is bare `!` (empty pattern after prefix strip)",
                        j + 1
                    )));
                }
            }
        }

        Ok(())
    }
}

impl Config {
    /// Load configuration from a TOML file
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            Error::config(format!(
                "Failed to read config file '{}': {}",
                path.as_ref().display(),
                e
            ))
        })?;

        Self::parse(&content)
    }

    /// Parse configuration from a TOML string
    pub fn parse(content: &str) -> Result<Self> {
        let config: Self =
            toml::from_str(content).map_err(|e| Error::config(format!("Invalid TOML: {}", e)))?;

        // Validate each rule
        for (i, rule) in config.rules.iter().enumerate() {
            Self::validate_rule(i, rule)?;
        }

        // Validate each credential
        for (i, cred) in config.credentials.iter().enumerate() {
            Self::validate_credential(i, cred)?;
        }

        // Validate auth config
        config.validate_auth()?;

        // Validate that generated local credentials have a secrets file path
        let has_generated = config.credentials.iter().any(|c| {
            matches!(
                c,
                Credential::Header {
                    local: LocalHeaderConfig::Generated { .. },
                    ..
                } | Credential::AwsSigV4 {
                    local: LocalSigV4Config::Generated { .. },
                    ..
                }
            )
        });
        if has_generated && config.proxy.generated_secrets_file.is_none() {
            return Err(Error::config(
                "generated local credentials require `generated_secrets_file` in [proxy] section",
            ));
        }

        Ok(config)
    }

    /// Validate a single rule for consistency, prefixing any error with
    /// the rule's [[rules]] index.
    fn validate_rule(index: usize, rule: &Rule) -> Result<()> {
        rule.validate()
            .map_err(|e| Error::config(format!("Rule #{}: {}", index + 1, e)))
    }

    /// Validate a single credential entry
    fn validate_credential(index: usize, cred: &Credential) -> Result<()> {
        let ctx = |msg: &str| Error::config(format!("Credential #{}: {}", index + 1, msg));

        // Validate URL pattern syntax
        use crate::filter::matcher::UrlPattern;
        UrlPattern::new(cred.url()).map_err(|e| ctx(&format!("invalid URL pattern: {}", e)))?;

        match cred {
            Credential::Header { header, .. } => {
                if header.is_empty() {
                    return Err(ctx("header name must not be empty"));
                }
            }
            Credential::AwsSigV4 {
                access_key_id,
                secret_access_key,
                ..
            } => {
                if access_key_id.is_empty() {
                    return Err(ctx("access_key_id must not be empty"));
                }
                if secret_access_key.is_empty() {
                    return Err(ctx("secret_access_key must not be empty"));
                }
            }
        }

        Ok(())
    }

    /// Validate proxy authentication config: both fields must be set or both absent.
    fn validate_auth(&self) -> Result<()> {
        match (&self.proxy.auth_username, &self.proxy.auth_password) {
            (Some(_), None) => Err(Error::config(
                "auth_username is set but auth_password is missing",
            )),
            (None, Some(_)) => Err(Error::config(
                "auth_password is set but auth_username is missing",
            )),
            _ => Ok(()),
        }
    }

    /// Resolve proxy authentication credentials.
    ///
    /// Returns `None` if auth is not configured.
    /// Resolves `${ENV_VAR}` placeholders in `auth_password`.
    pub fn resolved_auth(&self) -> Result<Option<(String, String)>> {
        self.resolved_auth_with(|name| std::env::var(name).ok())
    }

    /// Like [`Config::resolved_auth`], but with an injectable variable lookup so
    /// tests can resolve `${ENV_VAR}` placeholders without mutating the process
    /// environment. See [`resolve_credential_value_with`] for why that matters.
    pub fn resolved_auth_with(
        &self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<(String, String)>> {
        match (&self.proxy.auth_username, &self.proxy.auth_password) {
            (Some(username), Some(password)) => {
                let resolved_password = resolve_credential_value_with(password, lookup)?;
                Ok(Some((username.clone(), resolved_password)))
            }
            _ => Ok(None),
        }
    }

    /// Create a minimal configuration with just the essentials
    pub fn minimal(bind_address: String, ca_cert: String, ca_key: String) -> Self {
        Self {
            proxy: ProxyConfig {
                bind_address,
                ca_cert: Some(ca_cert),
                ca_key: Some(ca_key),
                auth_username: None,
                auth_password: None,
                upstream_override_port: None,
                upstream_tls_ca: None,
                direct_https_bind: None,
                direct_http_bind: None,
                permissive: false,
                generated_secrets_file: None,
                redirect_whitelist_ttl_secs: default_redirect_whitelist_ttl_secs(),
            },
            logging: LoggingConfig::default(),
            rules: Vec::new(),
            credentials: Vec::new(),
            approvals: None,
        }
    }

    /// Extract literal hostnames from all rule URL patterns.
    ///
    /// Returns `(literal_hosts, wildcard_hosts)`:
    /// - `literal_hosts`: hostnames that can go in `/etc/hosts` (no wildcards)
    /// - `wildcard_hosts`: host patterns containing `*` (skipped, for user warnings)
    ///
    /// Hostnames are deduplicated and sorted.
    pub fn extract_hosts(&self) -> (Vec<String>, Vec<String>) {
        let mut literal = std::collections::BTreeSet::new();
        let mut wildcard = std::collections::BTreeSet::new();

        for rule in &self.rules {
            if let Some(host) = extract_host_from_url(&rule.url) {
                if host.contains('*') {
                    wildcard.insert(host);
                } else {
                    literal.insert(host);
                }
            }
        }

        for cred in &self.credentials {
            if let Some(host) = extract_host_from_url(cred.url()) {
                if host.contains('*') {
                    wildcard.insert(host);
                } else {
                    literal.insert(host);
                }
            }
        }

        (
            literal.into_iter().collect(),
            wildcard.into_iter().collect(),
        )
    }
}

/// Extract the host portion from a URL pattern like `https://host.example.com/path`.
/// Returns the host without port, or None if the URL can't be parsed.
fn extract_host_from_url(url: &str) -> Option<String> {
    // Strip scheme (e.g. "https://", "http://", "wss://")
    let after_scheme = url.find("://").map(|i| &url[i + 3..])?;
    // Take up to the next '/' or ':'
    let host = after_scheme
        .split(['/', ':'])
        .next()
        .unwrap_or(after_scheme);
    if host.is_empty() {
        return None;
    }
    Some(host.to_string())
}

/// A credential value template with at most one `${VAR}` substitution.
///
/// Credentials carry a substitute "local" credential that the agent presents
/// to the proxy; the proxy verifies it against what the agent sent and then
/// rewrites the request with the real credential. To verify an incoming
/// header that the agent has constructed itself (e.g. `Authorization: Bearer
/// <token>`), we need to know the literal prefix/suffix around the variable
/// so we can isolate the secret portion. Hence at-most-one variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialTemplate {
    /// No `${VAR}` substitution — value is taken as-is.
    Literal(String),
    /// `prefix${var_name}suffix` form. `prefix` and `suffix` may be empty.
    Variable {
        prefix: String,
        var_name: String,
        suffix: String,
    },
}

impl CredentialTemplate {
    /// The env-var name when this template has a variable, else `None`.
    pub fn var_name(&self) -> Option<&str> {
        match self {
            CredentialTemplate::Variable { var_name, .. } => Some(var_name),
            CredentialTemplate::Literal(_) => None,
        }
    }

    /// Resolve to the final string by substituting the env var (if any).
    pub fn resolve(&self) -> Result<String> {
        self.resolve_with(|name| std::env::var(name).ok())
    }

    /// Like [`CredentialTemplate::resolve`], but with an injectable variable
    /// lookup. See [`resolve_credential_value_with`] for why tests need this.
    pub fn resolve_with(&self, lookup: impl Fn(&str) -> Option<String>) -> Result<String> {
        match self {
            CredentialTemplate::Literal(s) => Ok(s.clone()),
            CredentialTemplate::Variable {
                prefix,
                var_name,
                suffix,
            } => {
                let v = lookup(var_name).ok_or_else(|| {
                    Error::config(format!(
                        "environment variable '{}' is not set (required by credential)",
                        var_name
                    ))
                })?;
                Ok(format!("{}{}{}", prefix, v, suffix))
            }
        }
    }
}

/// Parse a credential value into a `CredentialTemplate`.
///
/// Allows zero or one `${VAR}` placeholder. Returns an error for unbalanced
/// braces, empty variable names, or multiple placeholders.
pub fn parse_credential_template(value: &str) -> Result<CredentialTemplate> {
    let mut occurrences: Vec<(usize, usize, String)> = Vec::new();
    let mut idx = 0;
    while let Some(rel) = value[idx..].find("${") {
        let start = idx + rel;
        let after = &value[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| Error::config("unclosed ${...} in credential value"))?;
        let var_name = &after[..end];
        if var_name.is_empty() {
            return Err(Error::config(
                "empty variable name in ${} placeholder of credential value",
            ));
        }
        if var_name.contains('$') || var_name.contains('{') {
            return Err(Error::config(
                "nested ${...} placeholders not supported in credential value",
            ));
        }
        occurrences.push((start, start + 2 + end, var_name.to_string()));
        idx = start + 2 + end + 1;
    }
    match occurrences.len() {
        0 => Ok(CredentialTemplate::Literal(value.to_string())),
        1 => {
            let (start, end, var_name) = occurrences.into_iter().next().unwrap();
            Ok(CredentialTemplate::Variable {
                prefix: value[..start].to_string(),
                var_name,
                suffix: value[end + 1..].to_string(),
            })
        }
        _ => Err(Error::config(
            "credential value must contain at most one ${VAR} placeholder",
        )),
    }
}

/// Extract the env var name from a simple `${VAR}` placeholder.
/// Returns None if the string is not a simple `${VAR}` pattern.
pub fn extract_env_var_name(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.starts_with("${") && trimmed.ends_with('}') && trimmed.len() > 3 {
        let inner = &trimmed[2..trimmed.len() - 1];
        if !inner.contains('$') && !inner.contains('{') && !inner.contains('}') {
            return Some(inner);
        }
    }
    None
}

/// Resolve `${ENV_VAR}` placeholders in a credential value string.
///
/// Replaces all `${...}` patterns with the corresponding environment variable value.
/// Returns an error if any referenced variable is not set.
pub fn resolve_credential_value(value: &str) -> Result<String> {
    resolve_credential_value_with(value, |name| std::env::var(name).ok())
}

/// Like [`resolve_credential_value`], but with an injectable variable lookup.
///
/// Production code uses the [`resolve_credential_value`] wrapper, which reads the
/// process environment. Tests pass an in-memory `lookup` so they never mutate the
/// global environment — mutating `environ` (`set_var`/`remove_var`) is `unsafe`
/// under Rust 2024 because it races with concurrent reads from other test threads
/// (libtest runs tests in parallel; the tokio/DNS/TLS machinery calls `getenv`).
pub fn resolve_credential_value_with(
    value: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String> {
    let mut result = String::with_capacity(value.len());
    let mut rest = value;

    while let Some(start) = rest.find("${") {
        result.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let end = after_open
            .find('}')
            .ok_or_else(|| Error::config("unclosed ${...} in credential value"))?;
        let var_name = &after_open[..end];
        if var_name.is_empty() {
            return Err(Error::config("empty variable name in ${} placeholder"));
        }
        let var_value = lookup(var_name).ok_or_else(|| {
            Error::config(format!(
                "environment variable '{}' is not set (required by credential)",
                var_name
            ))
        })?;
        result.push_str(&var_value);
        rest = &after_open[end + 1..];
    }
    result.push_str(rest);

    Ok(result)
}

/// Generate a random 32-byte hex string for local header credential values.
pub fn generate_random_header_value() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("system RNG failed");
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Generate a fake AWS access key ID (AKIA + 16 alphanumeric chars).
pub fn generate_fake_access_key_id() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).expect("system RNG failed");
    let chars: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let suffix: String = bytes
        .iter()
        .map(|b| chars[(*b as usize) % chars.len()] as char)
        .collect();
    format!("AKIA{}", suffix)
}

/// Generate a fake AWS secret access key (40 chars, base64).
pub fn generate_fake_secret_access_key() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 30];
    rng.fill(&mut bytes).expect("system RNG failed");
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyloros_test_support::test_report;

    fn assert_config_rejects(title: &str, toml_input: &str, expected_substr: Option<&str>) {
        let t = pyloros_test_support::TestReport::new(
            &format!("pyloros::config::tests::{}", title.replace(' ', "_")),
            title,
            file!(),
            line!(),
        );
        t.setup(format!("Parse TOML config:\n```\n{}\n```", toml_input));
        let result = Config::parse(toml_input);
        t.assert_true("should be error", result.is_err());
        if let Some(needle) = expected_substr {
            t.assert_contains("error message", &result.unwrap_err().to_string(), needle);
        }
    }

    #[test]
    fn test_parse_minimal_config() {
        let t = test_report!("Parse minimal config");
        let toml = r#"
[proxy]
bind_address = "127.0.0.1:3128"
ca_cert = "/path/to/ca.crt"
ca_key = "/path/to/ca.key"
"#;

        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "bind_address",
            &config.proxy.bind_address.as_str(),
            &"127.0.0.1:3128",
        );
        t.assert_eq(
            "ca_cert",
            &config.proxy.ca_cert,
            &Some("/path/to/ca.crt".to_string()),
        );
        t.assert_eq(
            "ca_key",
            &config.proxy.ca_key,
            &Some("/path/to/ca.key".to_string()),
        );
        t.assert_true("no rules", config.rules.is_empty());
    }

    #[test]
    fn test_parse_config_with_rules() {
        let t = test_report!("Parse config with rules");
        let toml = r#"
[proxy]
bind_address = "127.0.0.1:8080"

[[rules]]
method = "GET"
url = "https://api.example.com/health"

[[rules]]
method = "POST"
url = "https://api.example.com/users/*/profile"

[[rules]]
method = "*"
url = "https://*.github.com/*"

[[rules]]
method = "GET"
url = "wss://realtime.example.com/socket"
websocket = true
"#;

        let config = Config::parse(toml).unwrap();
        t.assert_eq("rule count", &config.rules.len(), &4usize);
        t.assert_eq(
            "rule[0] method",
            &config.rules[0].method.as_deref(),
            &Some("GET"),
        );
        t.assert_eq(
            "rule[0] url",
            &config.rules[0].url.as_str(),
            &"https://api.example.com/health",
        );
        t.assert_true("rule[0] not websocket", !config.rules[0].websocket);
        t.assert_eq(
            "rule[1] method",
            &config.rules[1].method.as_deref(),
            &Some("POST"),
        );
        t.assert_eq(
            "rule[2] method",
            &config.rules[2].method.as_deref(),
            &Some("*"),
        );
        t.assert_true("rule[3] websocket", config.rules[3].websocket);
    }

    #[test]
    fn test_default_values() {
        let t = test_report!("Default config values");
        let config = Config::parse("").unwrap();

        t.assert_eq(
            "bind_address",
            &config.proxy.bind_address.as_str(),
            &"127.0.0.1:8080",
        );
        t.assert_eq("log level", &config.logging.level.as_str(), &"info");
        t.assert_true("log allowed default", config.logging.log_allowed_requests);
        t.assert_true("log blocked default", config.logging.log_blocked_requests);
    }

    #[test]
    fn test_logging_section_without_level_defaults_to_info() {
        let t = test_report!("Logging section without level key defaults to info");
        let toml = r#"
[logging]
log_requests = true
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("level", &config.logging.level.as_str(), &"info");
    }

    #[test]
    fn test_logging_config_bool_false() {
        let t = test_report!("log_requests = false disables both");
        let toml = r#"
[logging]
level = "debug"
log_requests = false
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("level", &config.logging.level.as_str(), &"debug");
        t.assert_true("allowed disabled", !config.logging.log_allowed_requests);
        t.assert_true("blocked disabled", !config.logging.log_blocked_requests);
    }

    #[test]
    fn test_logging_config_bool_true() {
        let t = test_report!("log_requests = true enables both");
        let toml = r#"
[logging]
log_requests = true
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true("allowed enabled", config.logging.log_allowed_requests);
        t.assert_true("blocked enabled", config.logging.log_blocked_requests);
    }

    #[test]
    fn test_logging_config_table_mixed() {
        let t = test_report!("log_requests table with mixed values");
        let toml = r#"
[logging]
log_requests = { allowed = true, blocked = false }
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true("allowed enabled", config.logging.log_allowed_requests);
        t.assert_true("blocked disabled", !config.logging.log_blocked_requests);
    }

    #[test]
    fn test_logging_config_table_partial_defaults() {
        let t = test_report!("log_requests table with partial keys defaults missing");
        let toml = r#"
[logging]
log_requests = { blocked = false }
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true(
            "allowed defaults to true",
            config.logging.log_allowed_requests,
        );
        t.assert_true("blocked set to false", !config.logging.log_blocked_requests);
    }

    #[test]
    fn test_logging_config_omitted() {
        let t = test_report!("Omitted log_requests defaults to both true");
        let toml = r#"
[logging]
level = "warn"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true("allowed enabled", config.logging.log_allowed_requests);
        t.assert_true("blocked enabled", config.logging.log_blocked_requests);
    }

    #[test]
    fn test_upstream_override_fields() {
        let t = test_report!("Upstream override config fields");
        let toml = r#"
[proxy]
bind_address = "127.0.0.1:0"
ca_cert = "/path/to/ca.crt"
ca_key = "/path/to/ca.key"
upstream_override_port = 9443
upstream_tls_ca = "/path/to/upstream-ca.crt"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "override port",
            &config.proxy.upstream_override_port,
            &Some(9443),
        );
        t.assert_eq(
            "upstream TLS CA",
            &config.proxy.upstream_tls_ca,
            &Some("/path/to/upstream-ca.crt".to_string()),
        );
    }

    #[test]
    fn test_upstream_override_fields_default_to_none() {
        let t = test_report!("Upstream overrides default to None");
        let toml = r#"
[proxy]
bind_address = "127.0.0.1:8080"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "override port None",
            &config.proxy.upstream_override_port,
            &None,
        );
        t.assert_eq(
            "upstream TLS CA None",
            &config.proxy.upstream_tls_ca,
            &None::<String>,
        );
    }

    #[test]
    fn test_invalid_toml() {
        assert_config_rejects("Invalid TOML rejected", "this is not valid toml [[[", None);
    }

    #[test]
    fn test_git_rule_fetch() {
        let t = test_report!("Git fetch rule parses correctly");
        let toml = r#"
[[rules]]
git = "fetch"
url = "https://github.com/myorg/*"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("rule count", &config.rules.len(), &1usize);
        t.assert_eq("git", &config.rules[0].git.as_deref(), &Some("fetch"));
        t.assert_true("method is None", config.rules[0].method.is_none());
        t.assert_true("branches is None", config.rules[0].branches.is_none());
    }

    #[test]
    fn test_git_rule_push_with_branches() {
        let t = test_report!("Git push rule with branches parses correctly");
        let toml = r#"
[[rules]]
git = "push"
url = "https://github.com/myorg/repo"
branches = ["feature/*", "fix/*"]
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("rule count", &config.rules.len(), &1usize);
        t.assert_eq("git", &config.rules[0].git.as_deref(), &Some("push"));
        let branches = config.rules[0].branches.as_ref().unwrap();
        t.assert_eq("branch count", &branches.len(), &2usize);
        t.assert_eq("branch[0]", &branches[0].as_str(), &"feature/*");
        t.assert_eq("branch[1]", &branches[1].as_str(), &"fix/*");
    }

    #[test]
    fn test_git_rule_star() {
        let t = test_report!("Git * rule parses correctly");
        let toml = r#"
[[rules]]
git = "*"
url = "https://github.com/*"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("git", &config.rules[0].git.as_deref(), &Some("*"));
    }

    #[test]
    fn test_git_rule_validation_both_method_and_git() {
        assert_config_rejects(
            "Reject rule with both method and git",
            "[[rules]]\nmethod = \"GET\"\ngit = \"fetch\"\nurl = \"https://example.com/*\"",
            Some("both"),
        );
    }

    #[test]
    fn test_git_rule_validation_neither_method_nor_git() {
        assert_config_rejects(
            "Reject rule with neither method nor git",
            "[[rules]]\nurl = \"https://example.com/*\"",
            Some("either"),
        );
    }

    #[test]
    fn test_git_rule_validation_websocket_with_git() {
        assert_config_rejects(
            "Reject rule with websocket and git",
            "[[rules]]\ngit = \"fetch\"\nurl = \"https://example.com/*\"\nwebsocket = true",
            Some("mutually exclusive"),
        );
    }

    #[test]
    fn test_git_rule_validation_invalid_git_value() {
        assert_config_rejects(
            "Reject invalid git operation value",
            "[[rules]]\ngit = \"clone\"\nurl = \"https://example.com/*\"",
            Some("invalid"),
        );
    }

    #[test]
    fn test_git_rule_validation_branches_with_fetch() {
        assert_config_rejects(
            "Reject branches on fetch-only rule",
            "[[rules]]\ngit = \"fetch\"\nurl = \"https://example.com/*\"\nbranches = [\"main\"]",
            Some("branches"),
        );
    }

    #[test]
    fn test_git_rule_validation_branches_on_http_rule() {
        assert_config_rejects(
            "Reject branches on HTTP rule",
            "[[rules]]\nmethod = \"POST\"\nurl = \"https://example.com/*\"\nbranches = [\"main\"]",
            Some("git rules"),
        );
    }

    #[test]
    fn test_git_rule_validation_bare_bang_branch() {
        assert_config_rejects(
            "Reject bare ! branch pattern",
            "[[rules]]\ngit = \"push\"\nurl = \"https://example.com/*\"\nbranches = [\"!\"]",
            Some("bare `!`"),
        );
    }

    #[test]
    fn test_git_rule_with_deny_branch_patterns_parses() {
        let t = test_report!("Git push rule with deny branch patterns parses correctly");
        let toml = r#"
[[rules]]
git = "push"
url = "https://github.com/myorg/repo"
branches = ["*", "!main", "!release/*"]
"#;
        let config = Config::parse(toml).unwrap();
        let branches = config.rules[0].branches.as_ref().unwrap();
        t.assert_eq("branch count", &branches.len(), &3usize);
        t.assert_eq("branch[0]", &branches[0].as_str(), &"*");
        t.assert_eq("branch[1]", &branches[1].as_str(), &"!main");
        t.assert_eq("branch[2]", &branches[2].as_str(), &"!release/*");
    }

    #[test]
    fn test_git_rule_deny_only_branches_parses() {
        let t = test_report!("Git push rule with deny-only branch patterns parses correctly");
        let toml = r#"
[[rules]]
git = "push"
url = "https://github.com/myorg/repo"
branches = ["!main"]
"#;
        let config = Config::parse(toml).unwrap();
        let branches = config.rules[0].branches.as_ref().unwrap();
        t.assert_eq("branch count", &branches.len(), &1usize);
        t.assert_eq("branch[0]", &branches[0].as_str(), &"!main");
    }

    // --- Credential config tests ---

    #[test]
    fn test_parse_credentials() {
        let t = test_report!("Parse [[credentials]] with all fields");
        let toml = r#"
[[credentials]]
url = "https://api.example.com/*"
header = "x-api-key"
value = "my-secret-key"
local_value = "local-secret-key"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("credential count", &config.credentials.len(), &1usize);
        t.assert_eq(
            "url",
            &config.credentials[0].url(),
            &"https://api.example.com/*",
        );
        match &config.credentials[0] {
            Credential::Header { header, value, .. } => {
                t.assert_eq("header", &header.as_str(), &"x-api-key");
                t.assert_eq("value", &value.as_str(), &"my-secret-key");
            }
            other => panic!("expected Header, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_credentials_backward_compat() {
        let t = test_report!("Header credential with local_value");
        let toml = r#"
[[credentials]]
url = "https://api.example.com/*"
header = "x-api-key"
value = "my-secret-key"
local_value = "local-key"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true(
            "parsed as Header",
            matches!(&config.credentials[0], Credential::Header { .. }),
        );
    }

    #[test]
    fn test_parse_credentials_explicit_header_type() {
        let t = test_report!("Header credential with explicit type = header");
        let toml = r#"
[[credentials]]
type = "header"
url = "https://api.example.com/*"
header = "x-api-key"
value = "my-secret-key"
local_value = "local-key"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true(
            "parsed as Header",
            matches!(&config.credentials[0], Credential::Header { .. }),
        );
    }

    #[test]
    fn test_parse_aws_sigv4_credential() {
        let t = test_report!("Parse AWS SigV4 credential");
        let toml = r#"
[[credentials]]
type = "aws-sigv4"
url = "https://*.amazonaws.com/*"
access_key_id = "AKIAIOSFODNN7EXAMPLE"
secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
session_token = "FwoGZXIvYXdzEBYaD..."
local_access_key_id = "AKIALOCAL"
local_secret_access_key = "LOCALSECRET"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("credential count", &config.credentials.len(), &1usize);
        match &config.credentials[0] {
            Credential::AwsSigV4 {
                url,
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                t.assert_eq("url", &url.as_str(), &"https://*.amazonaws.com/*");
                t.assert_eq("key", &access_key_id.as_str(), &"AKIAIOSFODNN7EXAMPLE");
                t.assert_eq(
                    "secret",
                    &secret_access_key.as_str(),
                    &"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                );
                t.assert_eq(
                    "token",
                    &session_token.as_deref(),
                    &Some("FwoGZXIvYXdzEBYaD..."),
                );
            }
            other => panic!("expected AwsSigV4, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_aws_sigv4_no_session_token() {
        let t = test_report!("AWS SigV4 credential without session_token");
        let toml = r#"
[[credentials]]
type = "aws-sigv4"
url = "https://*.amazonaws.com/*"
access_key_id = "AKIAIOSFODNN7EXAMPLE"
secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
local_access_key_id = "AKIALOCAL"
local_secret_access_key = "LOCALSECRET"
"#;
        let config = Config::parse(toml).unwrap();
        match &config.credentials[0] {
            Credential::AwsSigV4 { session_token, .. } => {
                t.assert_true("no session token", session_token.is_none());
            }
            other => panic!("expected AwsSigV4, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_mixed_credentials() {
        let t = test_report!("Mixed header and aws-sigv4 credentials");
        let toml = r#"
[[credentials]]
url = "https://api.example.com/*"
header = "x-api-key"
value = "my-secret"
local_value = "local-secret"

[[credentials]]
type = "aws-sigv4"
url = "https://*.amazonaws.com/*"
access_key_id = "AKID"
secret_access_key = "SECRET"
local_access_key_id = "LOCALAKID"
local_secret_access_key = "LOCALSECRET"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq("credential count", &config.credentials.len(), &2usize);
        t.assert_true(
            "first is Header",
            matches!(&config.credentials[0], Credential::Header { .. }),
        );
        t.assert_true(
            "second is AwsSigV4",
            matches!(&config.credentials[1], Credential::AwsSigV4 { .. }),
        );
    }

    #[test]
    fn test_parse_no_credentials() {
        let t = test_report!("Config with no credentials (backward compat)");
        let config = Config::parse("").unwrap();
        t.assert_true("empty credentials", config.credentials.is_empty());
    }

    #[test]
    fn test_credential_reject_empty_header() {
        assert_config_rejects(
            "Reject credential with empty header name",
            "[[credentials]]\nurl = \"https://api.example.com/*\"\nheader = \"\"\nvalue = \"secret\"\nlocal_value = \"local\"",
            Some("header"),
        );
    }

    #[test]
    fn test_credential_reject_invalid_url_pattern() {
        assert_config_rejects(
            "Reject credential with invalid URL pattern",
            "[[credentials]]\nurl = \"not-a-url\"\nheader = \"x-api-key\"\nvalue = \"secret\"\nlocal_value = \"local\"",
            Some("URL pattern"),
        );
    }

    #[test]
    fn test_credential_reject_unknown_type() {
        assert_config_rejects(
            "Reject credential with unknown type",
            "[[credentials]]\ntype = \"oauth2\"\nurl = \"https://api.example.com/*\"",
            None,
        );
    }

    #[test]
    fn test_credential_reject_aws_empty_access_key() {
        assert_config_rejects(
            "Reject aws-sigv4 credential with empty access_key_id",
            "[[credentials]]\ntype = \"aws-sigv4\"\nurl = \"https://*.amazonaws.com/*\"\naccess_key_id = \"\"\nsecret_access_key = \"SECRET\"\nlocal_access_key_id = \"LAKID\"\nlocal_secret_access_key = \"LSECRET\"",
            Some("access_key_id"),
        );
    }

    #[test]
    fn test_credential_reject_aws_missing_secret() {
        assert_config_rejects(
            "Reject aws-sigv4 credential missing secret_access_key",
            "[[credentials]]\ntype = \"aws-sigv4\"\nurl = \"https://*.amazonaws.com/*\"\naccess_key_id = \"AKID\"\nlocal_access_key_id = \"LAKID\"\nlocal_secret_access_key = \"LSECRET\"",
            None,
        );
    }

    #[test]
    fn test_resolve_credential_value_env_var() {
        let t = test_report!("${ENV_VAR} resolution works");
        // Inject the lookup instead of mutating process env: set_var/remove_var
        // are unsafe under Rust 2024 and race with parallel test threads.
        let lookup = |name: &str| (name == "TEST_CRED_KEY_ABC").then(|| "resolved-value".into());
        let result = resolve_credential_value_with("${TEST_CRED_KEY_ABC}", lookup).unwrap();
        t.assert_eq("resolved", &result.as_str(), &"resolved-value");
    }

    #[test]
    fn test_resolve_credential_value_unset_var() {
        let t = test_report!("${UNSET_VAR} fails with descriptive error");
        let result = resolve_credential_value_with("${TEST_CRED_UNSET_XYZ}", |_| None);
        t.assert_true("error", result.is_err());
        let err = result.unwrap_err().to_string();
        t.assert_contains("names the variable", &err, "TEST_CRED_UNSET_XYZ");
    }

    #[test]
    fn test_resolve_credential_value_mixed() {
        let t = test_report!("Mixed literal + env var resolves correctly");
        let lookup = |name: &str| (name == "TEST_CRED_TOKEN_MIX").then(|| "tok123".into());
        let result =
            resolve_credential_value_with("Bearer ${TEST_CRED_TOKEN_MIX}", lookup).unwrap();
        t.assert_eq("resolved", &result.as_str(), &"Bearer tok123");
    }

    #[test]
    fn test_resolve_credential_value_literal_only() {
        let t = test_report!("Plain literal with no placeholders passes through");
        let result = resolve_credential_value_with("just-a-literal", |_| None).unwrap();
        t.assert_eq("passthrough", &result.as_str(), &"just-a-literal");
    }

    #[test]
    fn test_audit_log_config() {
        let t = test_report!("Parse config with audit_log path");
        let toml = r#"
[logging]
level = "info"
audit_log = "/var/log/pyloros/audit.jsonl"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "audit_log",
            &config.logging.audit_log,
            &Some("/var/log/pyloros/audit.jsonl".to_string()),
        );
    }

    #[test]
    fn test_audit_log_defaults_to_none() {
        let t = test_report!("Omitted audit_log defaults to None");
        let config = Config::parse("").unwrap();
        t.assert_eq("audit_log", &config.logging.audit_log, &None::<String>);
    }

    // --- Proxy auth config tests ---

    #[test]
    fn test_parse_auth_config() {
        let t = test_report!("Parse config with auth fields");
        let toml = r#"
[proxy]
bind_address = "127.0.0.1:8080"
auth_username = "admin"
auth_password = "secret"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "auth_username",
            &config.proxy.auth_username,
            &Some("admin".to_string()),
        );
        t.assert_eq(
            "auth_password",
            &config.proxy.auth_password,
            &Some("secret".to_string()),
        );
    }

    #[test]
    fn test_parse_auth_config_only_username() {
        let t = test_report!("Reject config with only auth_username");
        let toml = r#"
[proxy]
auth_username = "admin"
"#;
        let result = Config::parse(toml);
        t.assert_true("parse error", result.is_err());
        let err = result.unwrap_err().to_string();
        t.assert_contains("error mentions auth_password", &err, "auth_password");
    }

    #[test]
    fn test_parse_auth_config_only_password() {
        let t = test_report!("Reject config with only auth_password");
        let toml = r#"
[proxy]
auth_password = "secret"
"#;
        let result = Config::parse(toml);
        t.assert_true("parse error", result.is_err());
        let err = result.unwrap_err().to_string();
        t.assert_contains("error mentions auth_username", &err, "auth_username");
    }

    #[test]
    fn test_parse_auth_config_none() {
        let t = test_report!("Config without auth fields works (backward compat)");
        let config = Config::parse("").unwrap();
        t.assert_true(
            "auth_username is None",
            config.proxy.auth_username.is_none(),
        );
        t.assert_true(
            "auth_password is None",
            config.proxy.auth_password.is_none(),
        );
    }

    #[test]
    fn test_resolved_auth_env_var() {
        let t = test_report!("resolved_auth resolves ${ENV_VAR} in password");
        let toml = r#"
[proxy]
auth_username = "user1"
auth_password = "${TEST_PROXY_AUTH_PW_123}"
"#;
        let config = Config::parse(toml).unwrap();
        // Inject the lookup instead of mutating process env (see resolve_credential_value_with).
        let lookup = |name: &str| (name == "TEST_PROXY_AUTH_PW_123").then(|| "resolved-pw".into());
        let auth = config.resolved_auth_with(lookup).unwrap();
        t.assert_eq(
            "resolved auth",
            &auth,
            &Some(("user1".to_string(), "resolved-pw".to_string())),
        );
    }

    #[test]
    fn test_resolved_auth_none() {
        let t = test_report!("resolved_auth returns None when not configured");
        let config = Config::parse("").unwrap();
        let auth = config.resolved_auth().unwrap();
        t.assert_eq("no auth", &auth, &None);
    }

    // --- Local credential config tests ---

    #[test]
    fn test_parse_header_credential_with_local_value() {
        let t = test_report!("Parse header credential with local_value");
        let toml = r#"
[[credentials]]
url = "https://api.example.com/*"
header = "x-api-key"
value = "real-secret"
local_value = "local-secret"
"#;
        let config = Config::parse(toml).unwrap();
        match &config.credentials[0] {
            Credential::Header { local, .. } => {
                t.assert_true(
                    "local is Value",
                    matches!(local, LocalHeaderConfig::Value(v) if v == "local-secret"),
                );
            }
            other => panic!("expected Header, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_header_credential_with_local_generated() {
        let t = test_report!("Parse header credential with local_generated = true");
        let toml = r#"
[proxy]
generated_secrets_file = "/tmp/secrets.env"

[[credentials]]
url = "https://api.example.com/*"
header = "x-api-key"
value = "real-secret"
local_generated = true
local_env_name = "LOCAL_API_KEY"
"#;
        let config = Config::parse(toml).unwrap();
        match &config.credentials[0] {
            Credential::Header { local, .. } => {
                t.assert_true(
                    "local is Generated",
                    matches!(local, LocalHeaderConfig::Generated { env_name } if env_name.as_deref() == Some("LOCAL_API_KEY")),
                );
            }
            other => panic!("expected Header, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_sigv4_credential_with_local_explicit() {
        let t = test_report!("Parse SigV4 with local_access_key_id + local_secret_access_key");
        let toml = r#"
[[credentials]]
type = "aws-sigv4"
url = "https://*.amazonaws.com/*"
access_key_id = "AKIAREAL"
secret_access_key = "REALSECRET"
local_access_key_id = "AKIALOCAL"
local_secret_access_key = "LOCALSECRET"
"#;
        let config = Config::parse(toml).unwrap();
        match &config.credentials[0] {
            Credential::AwsSigV4 { local, .. } => {
                t.assert_true(
                    "local is Explicit",
                    matches!(local, LocalSigV4Config::Explicit { access_key_id, secret_access_key }
                        if access_key_id == "AKIALOCAL" && secret_access_key == "LOCALSECRET"),
                );
            }
            other => panic!("expected AwsSigV4, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_sigv4_credential_with_local_generated() {
        let t = test_report!("Parse SigV4 with local_generated = true + generated_secrets_file");
        let toml = r#"
[proxy]
generated_secrets_file = "/tmp/secrets.env"

[[credentials]]
type = "aws-sigv4"
url = "https://*.amazonaws.com/*"
access_key_id = "AKIAREAL"
secret_access_key = "REALSECRET"
local_generated = true
"#;
        let config = Config::parse(toml).unwrap();
        match &config.credentials[0] {
            Credential::AwsSigV4 { local, .. } => {
                t.assert_true(
                    "local is Generated",
                    matches!(local, LocalSigV4Config::Generated { .. }),
                );
            }
            other => panic!("expected AwsSigV4, got {:?}", other),
        }
    }

    #[test]
    fn test_reject_local_value_and_local_generated_together() {
        assert_config_rejects(
            "Reject local_value and local_generated together",
            "[[credentials]]\nurl = \"https://api.example.com/*\"\nheader = \"x-api-key\"\nvalue = \"secret\"\nlocal_value = \"local\"\nlocal_generated = true",
            Some("mutually exclusive"),
        );
    }

    #[test]
    fn test_reject_credential_without_local_config() {
        assert_config_rejects(
            "Reject header credential without any local config",
            "[[credentials]]\nurl = \"https://api.example.com/*\"\nheader = \"x-api-key\"\nvalue = \"secret\"",
            Some("local_value or local_generated"),
        );
    }

    #[test]
    fn test_reject_sigv4_without_local_config() {
        assert_config_rejects(
            "Reject aws-sigv4 credential without local config",
            "[[credentials]]\ntype = \"aws-sigv4\"\nurl = \"https://*.amazonaws.com/*\"\naccess_key_id = \"AKID\"\nsecret_access_key = \"SECRET\"",
            Some("local credentials"),
        );
    }

    #[test]
    fn test_reject_local_generated_without_secrets_file() {
        assert_config_rejects(
            "Reject local_generated without generated_secrets_file",
            "[[credentials]]\nurl = \"https://api.example.com/*\"\nheader = \"x-api-key\"\nvalue = \"secret\"\nlocal_generated = true",
            Some("generated_secrets_file"),
        );
    }

    #[test]
    fn test_extract_env_var_name() {
        let t = test_report!("extract_env_var_name extracts simple ${VAR} patterns");
        t.assert_eq(
            "simple var",
            &extract_env_var_name("${MY_VAR}"),
            &Some("MY_VAR"),
        );
        t.assert_eq(
            "with spaces",
            &extract_env_var_name("  ${MY_VAR}  "),
            &Some("MY_VAR"),
        );
        t.assert_eq(
            "not a var pattern",
            &extract_env_var_name("Bearer ${TOKEN}"),
            &None,
        );
        t.assert_eq("empty", &extract_env_var_name("${}"), &None);
        t.assert_eq("nested braces", &extract_env_var_name("${A{B}}"), &None);
        t.assert_eq("plain string", &extract_env_var_name("just-a-value"), &None);
    }

    // --- Credential template parsing tests ---

    #[test]
    fn test_parse_credential_template_simple_var() {
        let t = test_report!("parse_credential_template parses bare ${VAR}");
        let parsed = parse_credential_template("${TOKEN}").unwrap();
        t.assert_eq(
            "Variable form",
            &parsed,
            &CredentialTemplate::Variable {
                prefix: String::new(),
                var_name: "TOKEN".to_string(),
                suffix: String::new(),
            },
        );
    }

    #[test]
    fn test_parse_credential_template_prefix_suffix() {
        let t = test_report!("parse_credential_template captures prefix and suffix");
        let parsed = parse_credential_template("Bearer ${TOKEN}!").unwrap();
        t.assert_eq(
            "Variable with prefix/suffix",
            &parsed,
            &CredentialTemplate::Variable {
                prefix: "Bearer ".to_string(),
                var_name: "TOKEN".to_string(),
                suffix: "!".to_string(),
            },
        );
    }

    #[test]
    fn test_parse_credential_template_literal() {
        let t = test_report!("parse_credential_template returns Literal for plain string");
        let parsed = parse_credential_template("plain-value").unwrap();
        t.assert_eq(
            "Literal",
            &parsed,
            &CredentialTemplate::Literal("plain-value".to_string()),
        );
    }

    #[test]
    fn test_parse_credential_template_rejects_multiple_vars() {
        let err = parse_credential_template("${A}-${B}").unwrap_err();
        assert!(
            format!("{}", err).contains("at most one"),
            "expected 'at most one' error, got: {}",
            err
        );
    }

    #[test]
    fn test_parse_credential_template_rejects_unclosed() {
        let err = parse_credential_template("Bearer ${TOKEN").unwrap_err();
        assert!(
            format!("{}", err).contains("unclosed"),
            "expected 'unclosed' error, got: {}",
            err
        );
    }

    #[test]
    fn test_parse_credential_template_rejects_empty_var() {
        let err = parse_credential_template("${}").unwrap_err();
        assert!(
            format!("{}", err).contains("empty"),
            "expected 'empty' error, got: {}",
            err
        );
    }

    // --- Random generation tests ---

    #[test]
    fn test_generate_random_header_value() {
        let t = test_report!("generate_random_header_value returns 64-char hex string");
        let value = generate_random_header_value();
        t.assert_eq("length", &value.len(), &64usize);
        t.assert_true(
            "all hex chars",
            value.chars().all(|c| c.is_ascii_hexdigit()),
        );
    }

    #[test]
    fn test_generate_fake_access_key_id() {
        let t = test_report!("generate_fake_access_key_id starts with AKIA and is 20 chars");
        let key = generate_fake_access_key_id();
        t.assert_eq("length", &key.len(), &20usize);
        t.assert_true("starts with AKIA", key.starts_with("AKIA"));
    }

    #[test]
    fn test_generate_fake_secret_access_key() {
        let t = test_report!("generate_fake_secret_access_key is 40 chars");
        let key = generate_fake_secret_access_key();
        t.assert_eq("length", &key.len(), &40usize);
    }

    #[test]
    fn test_allow_redirects_defaults_empty() {
        let t = test_report!("Rule allow_redirects defaults to empty vec");
        let toml = r#"
[[rules]]
method = "GET"
url = "https://example.com/*"
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_true(
            "allow_redirects empty",
            config.rules[0].allow_redirects.is_empty(),
        );
    }

    #[test]
    fn test_allow_redirects_parses_list() {
        let t = test_report!("Rule allow_redirects parses a list of URL patterns");
        let toml = r#"
[[rules]]
method = "GET"
url = "https://github.com/*/releases/download/*"
allow_redirects = ["https://release-assets.githubusercontent.com/*", "*"]
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "allow_redirects length",
            &config.rules[0].allow_redirects.len(),
            &2usize,
        );
        t.assert_eq(
            "first pattern",
            &config.rules[0].allow_redirects[0].as_str(),
            &"https://release-assets.githubusercontent.com/*",
        );
        t.assert_eq(
            "second pattern",
            &config.rules[0].allow_redirects[1].as_str(),
            &"*",
        );
    }

    #[test]
    fn test_allow_redirects_rejects_invalid_pattern() {
        assert_config_rejects(
            "Invalid allow_redirects pattern rejected",
            r#"
[[rules]]
method = "GET"
url = "https://example.com/*"
allow_redirects = ["not a url"]
"#,
            Some("allow_redirects pattern"),
        );
    }

    #[test]
    fn test_redirect_whitelist_ttl_default() {
        let t = test_report!("redirect_whitelist_ttl_secs defaults to 60");
        let config = Config::parse("").unwrap();
        t.assert_eq(
            "ttl default",
            &config.proxy.redirect_whitelist_ttl_secs,
            &60u64,
        );
    }

    #[test]
    fn test_redirect_whitelist_ttl_override() {
        let t = test_report!("redirect_whitelist_ttl_secs can be overridden in config");
        let toml = r#"
[proxy]
redirect_whitelist_ttl_secs = 120
"#;
        let config = Config::parse(toml).unwrap();
        t.assert_eq(
            "ttl override",
            &config.proxy.redirect_whitelist_ttl_secs,
            &120u64,
        );
    }
}
