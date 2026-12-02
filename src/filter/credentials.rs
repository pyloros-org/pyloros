//! Credential injection engine

use hyper::header::HeaderMap;
use std::collections::HashMap;

use super::matcher::UrlPattern;
use crate::config::{
    Credential, CredentialTemplate, LocalHeaderConfig, LocalSigV4Config,
    generate_fake_access_key_id, generate_fake_secret_access_key, generate_random_header_value,
    parse_credential_template, resolve_credential_value_with,
};
use crate::error::{Error, Result};
use crate::filter::RequestInfo;

/// Resolved local credential for header type.
///
/// The agent constructs the header itself, substituting its env var into the
/// template the operator put in `value` (e.g. `Bearer ${TOKEN}`). To verify,
/// the proxy isolates the variable portion of the incoming header by stripping
/// the literal `prefix` and `suffix`, then compares the middle to `value`.
pub struct ResolvedLocalHeader {
    pub prefix: String,
    pub value: String,
    pub suffix: String,
}

/// Resolved local credential for SigV4 type.
pub struct ResolvedLocalSigV4 {
    pub access_key_id: String,
    pub secret_access_key: String,
}

/// A generated secret to be written to the secrets env file.
pub struct GeneratedSecret {
    pub env_name: String,
    pub value: String,
}

/// A resolved credential ready for matching and injection.
pub enum ResolvedCredential {
    Header {
        url_pattern: UrlPattern,
        url_display: String,
        header: String,
        value: String,
        local: ResolvedLocalHeader,
    },
    AwsSigV4 {
        url_pattern: UrlPattern,
        url_display: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        local: ResolvedLocalSigV4,
    },
}

/// Error type for local credential verification failures.
pub struct LocalCredentialMismatch {
    pub credential_url: String,
    pub credential_type: String,
}

impl ResolvedCredential {
    fn url_pattern(&self) -> &UrlPattern {
        match self {
            ResolvedCredential::Header { url_pattern, .. } => url_pattern,
            ResolvedCredential::AwsSigV4 { url_pattern, .. } => url_pattern,
        }
    }

    fn matches(&self, ri: &RequestInfo) -> bool {
        self.url_pattern()
            .matches(ri.scheme, ri.host, ri.port, ri.path, ri.query)
    }
}

/// Match a header value against a resolved local credential, isolating the
/// variable portion of `actual` by stripping the literal prefix and suffix
/// before comparing the middle to the resolved local secret.
fn header_matches_local(actual: &str, local: &ResolvedLocalHeader) -> bool {
    if !actual.starts_with(local.prefix.as_str()) || !actual.ends_with(local.suffix.as_str()) {
        return false;
    }
    if actual.len() < local.prefix.len() + local.suffix.len() {
        return false;
    }
    let middle = &actual[local.prefix.len()..actual.len() - local.suffix.len()];
    super::sigv4::constant_time_eq(middle.as_bytes(), local.value.as_bytes())
}

/// The value for a generated local credential named `env_name`: the one already
/// chosen for that name in this config, else the one from the existing file, else
/// a fresh one. Credentials that share an env-var name share one value.
fn pick_generated(
    chosen: &mut Vec<GeneratedSecret>,
    existing: &HashMap<String, String>,
    env_name: String,
    generate: fn() -> String,
) -> String {
    if let Some(s) = chosen.iter().find(|s| s.env_name == env_name) {
        return s.value.clone();
    }

    let value = existing.get(&env_name).cloned().unwrap_or_else(generate);
    chosen.push(GeneratedSecret {
        env_name,
        value: value.clone(),
    });
    value
}

/// Engine that matches requests and injects credentials into headers.
pub struct CredentialEngine {
    credentials: Vec<ResolvedCredential>,
}

impl CredentialEngine {
    /// Create a new credential engine, resolving env vars and compiling URL patterns.
    /// Returns the engine and the full set of generated secrets (the new file contents).
    ///
    /// `existing` maps env-var name → value from a previously written secrets file
    /// (or an empty map if none). When a credential's env-var name appears in
    /// `existing`, the value is reused so a proxy restart or reload doesn't
    /// rotate local credentials that the sandbox is still using.
    pub fn new(
        credentials: Vec<Credential>,
        existing: &HashMap<String, String>,
    ) -> Result<(Self, Vec<GeneratedSecret>)> {
        Self::new_with_lookup(credentials, existing, |name| std::env::var(name).ok())
    }

    /// Like [`CredentialEngine::new`], but with an injectable variable lookup so
    /// tests can resolve `${ENV_VAR}` placeholders without mutating the process
    /// environment (which is `unsafe` under Rust 2024 and races with parallel test
    /// threads — see `config::resolve_credential_value_with`).
    pub fn new_with_lookup(
        credentials: Vec<Credential>,
        existing: &HashMap<String, String>,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(Self, Vec<GeneratedSecret>)> {
        let mut resolved = Vec::with_capacity(credentials.len());
        let mut generated_secrets = Vec::new();
        for cred in &credentials {
            match cred {
                Credential::Header {
                    url,
                    header,
                    value,
                    local,
                } => {
                    let template = parse_credential_template(value)?;
                    let resolved_value = template.resolve_with(&lookup)?;
                    let url_pattern = UrlPattern::new(url)?;

                    let (prefix, suffix) = match &template {
                        CredentialTemplate::Variable { prefix, suffix, .. } => {
                            (prefix.clone(), suffix.clone())
                        }
                        CredentialTemplate::Literal(_) => (String::new(), String::new()),
                    };

                    let resolved_local = match local {
                        LocalHeaderConfig::Value(v) => {
                            let local_value = resolve_credential_value_with(v, &lookup)?;
                            ResolvedLocalHeader {
                                prefix,
                                value: local_value,
                                suffix,
                            }
                        }
                        LocalHeaderConfig::Generated { env_name } => {
                            let env = match env_name.as_deref() {
                                Some(n) => n.to_string(),
                                None => template
                                    .var_name()
                                    .ok_or_else(|| Error::config(format!(
                                        "header credential at {} with local_generated requires local_env_name when `value` has no ${{VAR}} placeholder",
                                        url
                                    )))?
                                    .to_string(),
                            };
                            let value = pick_generated(
                                &mut generated_secrets,
                                existing,
                                env,
                                generate_random_header_value,
                            );
                            ResolvedLocalHeader {
                                prefix,
                                value,
                                suffix,
                            }
                        }
                    };

                    resolved.push(ResolvedCredential::Header {
                        url_pattern,
                        url_display: url.clone(),
                        header: header.to_lowercase(),
                        value: resolved_value,
                        local: resolved_local,
                    });
                }
                Credential::AwsSigV4 {
                    url,
                    access_key_id,
                    secret_access_key,
                    session_token,
                    local,
                } => {
                    let akid_template = parse_credential_template(access_key_id)?;
                    let sak_template = parse_credential_template(secret_access_key)?;
                    let resolved_akid = akid_template.resolve_with(&lookup)?;
                    let resolved_sak = sak_template.resolve_with(&lookup)?;
                    let session_token = session_token
                        .as_deref()
                        .map(|t| resolve_credential_value_with(t, &lookup))
                        .transpose()?;
                    let url_pattern = UrlPattern::new(url)?;

                    let resolved_local = match local {
                        LocalSigV4Config::Explicit {
                            access_key_id: local_akid,
                            secret_access_key: local_sak,
                        } => {
                            let akid = resolve_credential_value_with(local_akid, &lookup)?;
                            let sak = resolve_credential_value_with(local_sak, &lookup)?;
                            ResolvedLocalSigV4 {
                                access_key_id: akid,
                                secret_access_key: sak,
                            }
                        }
                        LocalSigV4Config::Generated {
                            access_key_id_env_name,
                            secret_access_key_env_name,
                        } => {
                            let akid_env = match access_key_id_env_name.as_deref() {
                                Some(n) => n.to_string(),
                                None => akid_template
                                    .var_name()
                                    .ok_or_else(|| Error::config(format!(
                                        "aws-sigv4 credential at {} with local_generated requires local_access_key_id_env_name when `access_key_id` has no ${{VAR}} placeholder",
                                        url
                                    )))?
                                    .to_string(),
                            };
                            let sak_env = match secret_access_key_env_name.as_deref() {
                                Some(n) => n.to_string(),
                                None => sak_template
                                    .var_name()
                                    .ok_or_else(|| Error::config(format!(
                                        "aws-sigv4 credential at {} with local_generated requires local_secret_access_key_env_name when `secret_access_key` has no ${{VAR}} placeholder",
                                        url
                                    )))?
                                    .to_string(),
                            };
                            let akid = pick_generated(
                                &mut generated_secrets,
                                existing,
                                akid_env,
                                generate_fake_access_key_id,
                            );
                            let sak = pick_generated(
                                &mut generated_secrets,
                                existing,
                                sak_env,
                                generate_fake_secret_access_key,
                            );
                            ResolvedLocalSigV4 {
                                access_key_id: akid,
                                secret_access_key: sak,
                            }
                        }
                    };

                    resolved.push(ResolvedCredential::AwsSigV4 {
                        url_pattern,
                        url_display: url.clone(),
                        access_key_id: resolved_akid,
                        secret_access_key: resolved_sak,
                        session_token,
                        local: resolved_local,
                    });
                }
            }
        }
        Ok((
            Self {
                credentials: resolved,
            },
            generated_secrets,
        ))
    }

    /// Inject matching header credentials into the request headers.
    ///
    /// Only injects Header-type credentials. SigV4 credentials require body access
    /// and must use `inject_with_body()` instead.
    pub fn inject(&self, request_info: &RequestInfo, headers: &mut HeaderMap) {
        for cred in &self.credentials {
            if let ResolvedCredential::Header { header, value, .. } = cred
                && cred.matches(request_info)
            {
                tracing::debug!(header = %header, "Injecting credential");
                if let Ok(name) = hyper::header::HeaderName::from_bytes(header.as_bytes())
                    && let Ok(val) = hyper::header::HeaderValue::from_str(value)
                {
                    headers.insert(name, val);
                }
            }
        }
    }

    /// Returns true if any matching credential needs body access (SigV4).
    pub fn needs_body(&self, request_info: &RequestInfo) -> bool {
        self.credentials.iter().any(|cred| {
            matches!(cred, ResolvedCredential::AwsSigV4 { .. }) && cred.matches(request_info)
        })
    }

    /// Inject all matching credentials including body-aware ones (SigV4).
    ///
    /// - For Header creds: sets/overwrites the header
    /// - For AwsSigV4 creds: parses existing Authorization for region/service,
    ///   strips old AWS headers, computes SigV4, sets new headers
    pub fn inject_with_body(
        &self,
        request_info: &RequestInfo,
        headers: &mut HeaderMap,
        body: &[u8],
    ) {
        for cred in &self.credentials {
            if !cred.matches(request_info) {
                continue;
            }
            match cred {
                ResolvedCredential::Header { header, value, .. } => {
                    tracing::debug!(header = %header, "Injecting credential");
                    if let Ok(name) = hyper::header::HeaderName::from_bytes(header.as_bytes())
                        && let Ok(val) = hyper::header::HeaderValue::from_str(value)
                    {
                        headers.insert(name, val);
                    }
                }
                ResolvedCredential::AwsSigV4 {
                    access_key_id,
                    secret_access_key,
                    session_token,
                    ..
                } => {
                    // Parse existing Authorization header for region/service
                    let auth_header = headers
                        .get(hyper::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");

                    let parsed = match super::sigv4::parse_authorization(auth_header) {
                        Some(p) => p,
                        None => {
                            tracing::debug!(
                                "No parseable AWS Authorization header, skipping SigV4"
                            );
                            continue;
                        }
                    };

                    tracing::debug!(
                        region = %parsed.region,
                        service = %parsed.service,
                        "Re-signing request with AWS SigV4"
                    );

                    // Strip old AWS headers
                    headers.remove(hyper::header::AUTHORIZATION);
                    headers.remove("x-amz-date");
                    headers.remove("x-amz-content-sha256");
                    headers.remove("x-amz-security-token");

                    // Collect headers for signing (lowercase name, trimmed value)
                    let mut sign_headers: Vec<(String, String)> = headers
                        .iter()
                        .map(|(name, value)| {
                            (
                                name.as_str().to_lowercase(),
                                value.to_str().unwrap_or("").trim().to_string(),
                            )
                        })
                        .collect();
                    sign_headers.sort_by(|a, b| a.0.cmp(&b.0));

                    // Build canonical URI and query
                    let canonical_uri = request_info.path;
                    let query = request_info.query.unwrap_or("");

                    let new_headers = super::sigv4::sign_request(
                        access_key_id,
                        secret_access_key,
                        session_token.as_deref(),
                        request_info.method,
                        canonical_uri,
                        query,
                        &sign_headers,
                        body,
                        &parsed.region,
                        &parsed.service,
                    );

                    for (name, value) in new_headers {
                        if let Ok(header_name) =
                            hyper::header::HeaderName::from_bytes(name.as_bytes())
                            && let Ok(header_value) = hyper::header::HeaderValue::from_str(&value)
                        {
                            headers.insert(header_name, header_value);
                        }
                    }
                }
            }
        }
    }

    /// Number of configured credentials.
    pub fn credential_count(&self) -> usize {
        self.credentials.len()
    }

    /// Return `(type, url_pattern)` pairs for all credentials that match the given request.
    ///
    /// Used by the audit logger to record which credentials were applied.
    pub fn matched_credential_infos(&self, request_info: &RequestInfo) -> Vec<(String, String)> {
        self.credentials
            .iter()
            .filter(|c| c.matches(request_info))
            .map(|c| match c {
                ResolvedCredential::Header { url_display, .. } => {
                    ("header".to_string(), url_display.clone())
                }
                ResolvedCredential::AwsSigV4 { url_display, .. } => {
                    ("aws-sigv4".to_string(), url_display.clone())
                }
            })
            .collect()
    }

    /// Credential descriptions for display (e.g. in validate-config output).
    pub fn credential_descriptions(&self) -> Vec<String> {
        self.credentials
            .iter()
            .map(|c| match c {
                ResolvedCredential::Header {
                    url_display,
                    header,
                    ..
                } => {
                    format!("header={} url={} (local: configured)", header, url_display)
                }
                ResolvedCredential::AwsSigV4 { url_display, .. } => {
                    format!("aws-sigv4 url={} (local: configured)", url_display)
                }
            })
            .collect()
    }

    /// Verify local credentials for all matching header-type credentials.
    /// Returns Ok(()) if all pass, or Err on first mismatch.
    /// Only checks Header credentials (not SigV4 which need body).
    pub fn verify_local(
        &self,
        request_info: &RequestInfo,
        headers: &HeaderMap,
    ) -> std::result::Result<(), LocalCredentialMismatch> {
        for cred in &self.credentials {
            if !cred.matches(request_info) {
                continue;
            }
            if let ResolvedCredential::Header {
                header,
                local,
                url_display,
                ..
            } = cred
            {
                let actual = headers
                    .get(header.as_str())
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !header_matches_local(actual, local) {
                    return Err(LocalCredentialMismatch {
                        credential_url: url_display.clone(),
                        credential_type: "header".to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Verify local credentials for all matching credentials including SigV4.
    pub fn verify_local_with_body(
        &self,
        request_info: &RequestInfo,
        headers: &HeaderMap,
        body: &[u8],
    ) -> std::result::Result<(), LocalCredentialMismatch> {
        for cred in &self.credentials {
            if !cred.matches(request_info) {
                continue;
            }
            match cred {
                ResolvedCredential::Header {
                    header,
                    local,
                    url_display,
                    ..
                } => {
                    let actual = headers
                        .get(header.as_str())
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !header_matches_local(actual, local) {
                        return Err(LocalCredentialMismatch {
                            credential_url: url_display.clone(),
                            credential_type: "header".to_string(),
                        });
                    }
                }
                ResolvedCredential::AwsSigV4 {
                    local, url_display, ..
                } => {
                    let auth_header = headers
                        .get(hyper::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");

                    // Collect all headers for verification.
                    // In HTTP/1.1 through hyper, the Host header may not be present
                    // as an explicit header (it's extracted from the URI). We add it
                    // from request_info if missing, since SigV4 typically signs it.
                    let mut all_headers: Vec<(String, String)> = headers
                        .iter()
                        .filter(|(name, _)| name.as_str() != "authorization")
                        .map(|(name, value)| {
                            (
                                name.as_str().to_lowercase(),
                                value.to_str().unwrap_or("").trim().to_string(),
                            )
                        })
                        .collect();
                    if !all_headers.iter().any(|(k, _)| k == "host") {
                        all_headers.push(("host".to_string(), request_info.host.to_string()));
                    }
                    all_headers.sort_by(|a, b| a.0.cmp(&b.0));

                    if !super::sigv4::verify_request_signature(
                        &local.access_key_id,
                        &local.secret_access_key,
                        request_info.method,
                        request_info.path,
                        request_info.query.unwrap_or(""),
                        &all_headers,
                        body,
                        auth_header,
                    ) {
                        return Err(LocalCredentialMismatch {
                            credential_url: url_display.clone(),
                            credential_type: "aws-sigv4".to_string(),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyloros_test_support::test_report;

    fn make_credential(url: &str, header: &str, value: &str) -> Credential {
        Credential::Header {
            url: url.to_string(),
            header: header.to_string(),
            value: value.to_string(),
            local: LocalHeaderConfig::Value("test-local".to_string()),
        }
    }

    fn make_sigv4_credential(url: &str) -> Credential {
        Credential::AwsSigV4 {
            url: url.to_string(),
            access_key_id: "AKID".to_string(),
            secret_access_key: "SECRET".to_string(),
            session_token: None,
            local: LocalSigV4Config::Explicit {
                access_key_id: "LOCALAKID".to_string(),
                secret_access_key: "LOCALSECRET".to_string(),
            },
        }
    }

    #[test]
    fn test_url_pattern_matching() {
        let t = test_report!("Credential matches request with wildcard URL");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://api.example.com/*",
                "x-api-key",
                "secret123",
            )],
            &Default::default(),
        )
        .unwrap();

        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/v1/data", None);
        let mut headers = HeaderMap::new();
        engine.inject(&ri, &mut headers);
        t.assert_eq(
            "header injected",
            &headers.get("x-api-key").unwrap().to_str().unwrap(),
            &"secret123",
        );
    }

    #[test]
    fn test_header_overwrite() {
        let t = test_report!("Credential overwrites existing header");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://api.example.com/*",
                "x-api-key",
                "real-secret",
            )],
            &Default::default(),
        )
        .unwrap();

        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "dummy-value".parse().unwrap());
        engine.inject(&ri, &mut headers);
        t.assert_eq(
            "overwritten",
            &headers.get("x-api-key").unwrap().to_str().unwrap(),
            &"real-secret",
        );
    }

    #[test]
    fn test_multiple_credentials_different_headers() {
        let t = test_report!("Multiple credentials for different headers both injected");
        let (engine, _) = CredentialEngine::new(
            vec![
                make_credential("https://api.example.com/*", "x-api-key", "key123"),
                make_credential("https://api.example.com/*", "authorization", "Bearer tok"),
            ],
            &Default::default(),
        )
        .unwrap();

        let ri = RequestInfo::http("POST", "https", "api.example.com", None, "/data", None);
        let mut headers = HeaderMap::new();
        engine.inject(&ri, &mut headers);
        t.assert_eq(
            "x-api-key",
            &headers.get("x-api-key").unwrap().to_str().unwrap(),
            &"key123",
        );
        t.assert_eq(
            "authorization",
            &headers.get("authorization").unwrap().to_str().unwrap(),
            &"Bearer tok",
        );
    }

    #[test]
    fn test_last_match_wins() {
        let t = test_report!("Last match wins for same header");
        let (engine, _) = CredentialEngine::new(
            vec![
                make_credential("https://*.example.com/*", "x-api-key", "first"),
                make_credential("https://api.example.com/*", "x-api-key", "second"),
            ],
            &Default::default(),
        )
        .unwrap();

        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let mut headers = HeaderMap::new();
        engine.inject(&ri, &mut headers);
        t.assert_eq(
            "last wins",
            &headers.get("x-api-key").unwrap().to_str().unwrap(),
            &"second",
        );
    }

    #[test]
    fn test_no_match() {
        let t = test_report!("No match leaves headers unchanged");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://other.example.com/*",
                "x-api-key",
                "secret",
            )],
            &Default::default(),
        )
        .unwrap();

        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let mut headers = HeaderMap::new();
        engine.inject(&ri, &mut headers);
        t.assert_true("no header added", headers.get("x-api-key").is_none());
    }

    #[test]
    fn test_matched_credential_infos_match() {
        let t = test_report!("matched_credential_infos returns matching credentials");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://api.example.com/*",
                "x-api-key",
                "secret123",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/v1/data", None);
        let infos = engine.matched_credential_infos(&ri);
        t.assert_eq("count", &infos.len(), &1usize);
        t.assert_eq("type", &infos[0].0.as_str(), &"header");
        t.assert_eq(
            "url_pattern",
            &infos[0].1.as_str(),
            &"https://api.example.com/*",
        );
    }

    #[test]
    fn test_matched_credential_infos_no_match() {
        let t = test_report!("matched_credential_infos returns empty for non-matching request");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://other.example.com/*",
                "x-api-key",
                "secret",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let infos = engine.matched_credential_infos(&ri);
        t.assert_true("empty", infos.is_empty());
    }

    #[test]
    fn test_credential_count() {
        let t = test_report!("credential_count returns correct count");
        let (engine, _) = CredentialEngine::new(
            vec![
                make_credential("https://a.com/*", "x-key", "a"),
                make_credential("https://b.com/*", "x-key", "b"),
            ],
            &Default::default(),
        )
        .unwrap();
        t.assert_eq("count", &engine.credential_count(), &2usize);
    }

    // --- needs_body tests ---

    #[test]
    fn test_needs_body_false_for_header_credentials() {
        let t = test_report!("needs_body returns false when only Header credentials match");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential(
                "https://api.example.com/*",
                "x-api-key",
                "secret",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        t.assert_true("needs_body is false", !engine.needs_body(&ri));
    }

    #[test]
    fn test_needs_body_true_for_matching_sigv4() {
        let t = test_report!("needs_body returns true for matching AwsSigV4 credential");
        let (engine, _) = CredentialEngine::new(
            vec![make_sigv4_credential("https://*.amazonaws.com/*")],
            &Default::default(),
        )
        .unwrap();
        let matching_ri = RequestInfo::http(
            "GET",
            "https",
            "s3.amazonaws.com",
            None,
            "/bucket/key",
            None,
        );
        t.assert_true("matching sigv4 needs body", engine.needs_body(&matching_ri));

        let non_matching_ri =
            RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        t.assert_true(
            "non-matching sigv4 does not need body",
            !engine.needs_body(&non_matching_ri),
        );
    }

    #[test]
    fn test_shared_env_name_shares_generated_value() {
        let t = test_report!("Generated credentials sharing an env-var name share one value");
        let generated = |url: &str| Credential::Header {
            url: url.to_string(),
            header: "x-api-key".to_string(),
            value: "${SHARED_TOKEN}".to_string(),
            local: LocalHeaderConfig::Generated { env_name: None },
        };
        let lookup = |name: &str| (name == "SHARED_TOKEN").then(|| "real".to_string());
        let (engine, secrets) = CredentialEngine::new_with_lookup(
            vec![
                generated("https://a.example.com/*"),
                generated("https://b.example.com/*"),
            ],
            &Default::default(),
            lookup,
        )
        .unwrap();
        t.assert_eq("one secret written", &secrets.len(), &1usize);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", secrets[0].value.parse().unwrap());
        for host in ["a.example.com", "b.example.com"] {
            let ri = RequestInfo::http("GET", "https", host, None, "/", None);
            t.assert_true(host, engine.verify_local(&ri, &headers).is_ok());
        }
    }

    // --- verify_local tests ---

    fn make_credential_with_local(
        url: &str,
        header: &str,
        value: &str,
        local_value: &str,
    ) -> Credential {
        Credential::Header {
            url: url.to_string(),
            header: header.to_string(),
            value: value.to_string(),
            local: LocalHeaderConfig::Value(local_value.to_string()),
        }
    }

    #[test]
    fn test_verify_local_rejects_wrong_header_value() {
        let t = test_report!("verify_local rejects when header value doesn't match local");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential_with_local(
                "https://api.example.com/*",
                "x-api-key",
                "real-secret",
                "expected-local",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "wrong-value".parse().unwrap());
        let result = engine.verify_local(&ri, &headers);
        t.assert_true("should reject", result.is_err());
        let err = result.unwrap_err();
        t.assert_eq("type", &err.credential_type.as_str(), &"header");
    }

    #[test]
    fn test_verify_local_passes_matching_header_value() {
        let t = test_report!("verify_local passes when header value matches local");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential_with_local(
                "https://api.example.com/*",
                "x-api-key",
                "real-secret",
                "expected-local",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "expected-local".parse().unwrap());
        let result = engine.verify_local(&ri, &headers);
        t.assert_true("should pass", result.is_ok());
    }

    #[test]
    fn test_verify_local_rejects_missing_header() {
        let t = test_report!("verify_local rejects when header is missing entirely");
        let (engine, _) = CredentialEngine::new(
            vec![make_credential_with_local(
                "https://api.example.com/*",
                "x-api-key",
                "real-secret",
                "expected-local",
            )],
            &Default::default(),
        )
        .unwrap();
        let ri = RequestInfo::http("GET", "https", "api.example.com", None, "/test", None);
        let headers = HeaderMap::new();
        let result = engine.verify_local(&ri, &headers);
        t.assert_true("should reject", result.is_err());
    }
}
