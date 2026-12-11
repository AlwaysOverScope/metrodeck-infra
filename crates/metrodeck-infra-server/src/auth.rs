use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use metrodeck_infra_drivers::{SsrfSafeDnsResolver, validate_and_resolve_https_url};
use metrodeck_infra_protocol::{InfraAuthConfig, InfraAuthMode, InfraOidcConfig, TenantContext};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{Context as DigestContext, SHA256};
use ring::hmac;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

use crate::routes::is_allowed_cors_origin;
use crate::state::InfraAppState;

const CLOCK_SKEW_SECS: i64 = 30;
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_JWKS_CACHE_ENTRIES: usize = 64;
const MAX_OIDC_DOCUMENT_BYTES: usize = 1024 * 1024; // 1 MiB cap for OIDC discovery & JWKS responses
const OAUTH_CACHE_TTL: Duration = Duration::from_secs(300);
const OAUTH_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_OAUTH_VALID_CACHE_ENTRIES: usize = 512;
const MAX_OAUTH_NEGATIVE_CACHE_ENTRIES: usize = 512;
const GITHUB_PROBE_WINDOW: Duration = Duration::from_secs(60);
const GITHUB_PROBE_MAX_PER_WINDOW: usize = 30;
const GITHUB_PROBE_GLOBAL_MAX_PER_WINDOW: usize = 120;
const MAX_GITHUB_PROBE_IPS: usize = 1024;

#[derive(Debug)]
pub struct AuthError {
    pub status: StatusCode,
    pub message: String,
}

impl AuthError {
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
        }
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }

    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.message,
                "status": self.status.as_u16(),
            })),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OidcDiscoveryDoc {
    jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    #[serde(default)]
    kid: Option<String>,
    kty: String,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

struct CachedJwks {
    fetched_at: Instant,
    keys: Vec<JwkKey>,
}

#[derive(Clone)]
struct CachedOAuthIdentity {
    fetched_at: Instant,
    expires_at_unix: i64,
    sub: String,
    verified_email: Option<String>,
}

#[derive(Clone)]
struct CachedOAuthNegative {
    fetched_at: Instant,
    reason: String,
}

#[derive(Default)]
struct GithubProbeLimiter {
    by_ip: HashMap<String, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

/// Normalize client IP rate-limit keys so IPv6 hosts on a `/64` allocation cannot evade
/// per-IP caps by rotating across `/128` addresses.
fn normalize_rate_limit_ip_key(client_ip: &str) -> String {
    let trimmed = client_ip.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let segs = v6.segments();
            let prefix = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
        Err(_) => trimmed.to_string(),
    }
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, AuthError> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(AuthError::unauthorized(format!(
                "{label} response size {len} exceeds maximum allowed {max_bytes} bytes"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AuthError::unauthorized(format!("{label} response read error: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AuthError::unauthorized(format!(
                "{label} response exceeded maximum allowed {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Verifier supporting multi-provider OIDC Discovery + JWKS (RS256), primary-only HMAC-SHA256 (HS256),
/// and audience-bound GitHub OAuth REST verification with RBAC (Admins vs Sandboxed Members).
pub struct OidcVerifier {
    http: reqwest::Client,
    jwks_cache: RwLock<HashMap<String, CachedJwks>>,
    oauth_valid_cache: RwLock<HashMap<String, CachedOAuthIdentity>>,
    oauth_negative_cache: RwLock<HashMap<String, CachedOAuthNegative>>,
    github_probe_limiter: Mutex<GithubProbeLimiter>,
}

impl OidcVerifier {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(true)))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .expect("failed to build SSRF-hardened OIDC HTTP client");
        Self {
            http,
            jwks_cache: RwLock::new(HashMap::new()),
            oauth_valid_cache: RwLock::new(HashMap::new()),
            oauth_negative_cache: RwLock::new(HashMap::new()),
            github_probe_limiter: Mutex::new(GithubProbeLimiter::default()),
        }
    }

    async fn insert_jwks_bounded(&self, key: String, keys: Vec<JwkKey>) {
        let mut cache = self.jwks_cache.write().await;
        cache.retain(|_, v| v.fetched_at.elapsed() < JWKS_CACHE_TTL);
        while cache.len() >= MAX_JWKS_CACHE_ENTRIES {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.fetched_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            } else {
                break;
            }
        }
        cache.insert(
            key,
            CachedJwks {
                fetched_at: Instant::now(),
                keys,
            },
        );
    }

    async fn insert_oauth_valid_bounded(&self, key: String, entry: CachedOAuthIdentity) {
        self.oauth_negative_cache.write().await.remove(&key);
        let mut cache = self.oauth_valid_cache.write().await;
        cache.retain(|_, v| v.fetched_at.elapsed() < OAUTH_CACHE_TTL);
        while cache.len() >= MAX_OAUTH_VALID_CACHE_ENTRIES {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.fetched_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            } else {
                break;
            }
        }
        cache.insert(key, entry);
    }

    async fn insert_oauth_negative_bounded(&self, key: String, entry: CachedOAuthNegative) {
        let mut cache = self.oauth_negative_cache.write().await;
        cache.retain(|_, v| v.fetched_at.elapsed() < OAUTH_NEGATIVE_CACHE_TTL);
        while cache.len() >= MAX_OAUTH_NEGATIVE_CACHE_ENTRIES {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.fetched_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            } else {
                break;
            }
        }
        cache.insert(key, entry);
    }

    async fn acquire_github_probe_slot(&self, client_ip: &str) -> Result<(), AuthError> {
        self.acquire_github_probe_slot_with_limits(
            client_ip,
            GITHUB_PROBE_MAX_PER_WINDOW,
            GITHUB_PROBE_GLOBAL_MAX_PER_WINDOW,
        )
        .await
    }

    async fn acquire_github_probe_slot_with_limits(
        &self,
        client_ip: &str,
        per_ip_max: usize,
        global_max: usize,
    ) -> Result<(), AuthError> {
        let ip_key = normalize_rate_limit_ip_key(client_ip);
        let mut limiter = self.github_probe_limiter.lock().await;
        let now = Instant::now();

        // 1. Prune and enforce global outbound GitHub verification cap first.
        while let Some(&front) = limiter.global.front() {
            if now.duration_since(front) >= GITHUB_PROBE_WINDOW {
                limiter.global.pop_front();
            } else {
                break;
            }
        }
        if limiter.global.len() >= global_max {
            return Err(AuthError::too_many_requests(
                "global GitHub OAuth verification rate limit exceeded; retry shortly",
            ));
        }

        // 2. Keep per-IP map strictly bounded.
        if limiter.by_ip.len() >= MAX_GITHUB_PROBE_IPS && !limiter.by_ip.contains_key(&ip_key) {
            limiter.by_ip.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= GITHUB_PROBE_WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            while limiter.by_ip.len() >= MAX_GITHUB_PROBE_IPS {
                if let Some(oldest_ip) = limiter
                    .by_ip
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    limiter.by_ip.remove(&oldest_ip);
                } else {
                    break;
                }
            }
        }

        let queue = limiter.by_ip.entry(ip_key).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= GITHUB_PROBE_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= per_ip_max {
            return Err(AuthError::too_many_requests(
                "GitHub OAuth verification rate limit exceeded; retry shortly",
            ));
        }
        queue.push_back(now);
        limiter.global.push_back(now);
        Ok(())
    }

    async fn fetch_jwks_for(
        &self,
        issuer_url: &str,
        jwks_uri_override: Option<&str>,
    ) -> Result<Vec<JwkKey>, AuthError> {
        let cache_key = jwks_uri_override
            .map(String::from)
            .unwrap_or_else(|| issuer_url.to_string());

        {
            let cache = self.jwks_cache.read().await;
            if let Some(entry) = cache.get(&cache_key) {
                if entry.fetched_at.elapsed() < JWKS_CACHE_TTL {
                    return Ok(entry.keys.clone());
                }
            }
        }

        let jwks_uri = if let Some(uri) = jwks_uri_override {
            uri.to_string()
        } else {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                issuer_url.trim_end_matches('/')
            );
            let validated_discovery = validate_and_resolve_https_url(&discovery_url, true)
                .await
                .map_err(|e| AuthError::unauthorized(format!("OIDC discovery URL rejected: {e}")))?;
            let resp = self
                .http
                .get(validated_discovery)
                .send()
                .await
                .map_err(|e| AuthError::unauthorized(format!("OIDC discovery failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AuthError::unauthorized(format!(
                    "OIDC discovery returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let doc_bytes =
                read_bounded_response_bytes(resp, MAX_OIDC_DOCUMENT_BYTES, "OIDC discovery").await?;
            let doc: OidcDiscoveryDoc = serde_json::from_slice(&doc_bytes).map_err(|e| {
                AuthError::unauthorized(format!("invalid OIDC discovery document: {e}"))
            })?;
            doc.jwks_uri
        };

        let validated_jwks = validate_and_resolve_https_url(&jwks_uri, true)
            .await
            .map_err(|e| AuthError::unauthorized(format!("JWKS URL rejected: {e}")))?;
        let resp = self
            .http
            .get(validated_jwks)
            .send()
            .await
            .map_err(|e| AuthError::unauthorized(format!("JWKS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AuthError::unauthorized(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let jwks_bytes =
            read_bounded_response_bytes(resp, MAX_OIDC_DOCUMENT_BYTES, "JWKS").await?;
        let jwks: JwksDocument = serde_json::from_slice(&jwks_bytes)
            .map_err(|e| AuthError::unauthorized(format!("invalid JWKS JSON: {e}")))?;

        self.insert_jwks_bounded(cache_key, jwks.keys.clone()).await;
        Ok(jwks.keys)
    }

    /// Unified entrypoint for bearer tokens when `auth.mode == Oidc`:
    /// - 3-part JWTs are verified against the primary issuer or matching `trusted_providers` issuer.
    /// - Non-JWT OAuth tokens (e.g. GitHub `gho_...`) are verified via GitHub API when enabled.
    pub async fn verify_bearer(
        &self,
        token: &str,
        oidc: &InfraOidcConfig,
    ) -> Result<TenantContext, AuthError> {
        self.verify_bearer_with_client_ip(token, oidc, "unknown")
            .await
    }

    pub async fn verify_bearer_with_client_ip(
        &self,
        token: &str,
        oidc: &InfraOidcConfig,
        client_ip: &str,
    ) -> Result<TenantContext, AuthError> {
        if token.split('.').count() == 3 {
            return self.verify_jwt(token, oidc).await;
        }
        let github_enabled = oidc.allow_github_oauth
            || oidc
                .trusted_providers
                .iter()
                .any(|p| p.enabled && p.provider.eq_ignore_ascii_case("github"));
        if github_enabled {
            return self.verify_github_oauth(token, oidc, client_ip).await;
        }
        Err(AuthError::unauthorized(
            "malformed JWT (and GitHub OAuth is not enabled on this Infra)",
        ))
    }

    async fn verify_github_oauth(
        &self,
        token: &str,
        oidc: &InfraOidcConfig,
        client_ip: &str,
    ) -> Result<TenantContext, AuthError> {
        // INFRA-R3-M1: Validate GitHub token format BEFORE consuming rate-limit slots or hitting api.github.com.
        if !is_valid_github_token_format(token) {
            return Err(AuthError::unauthorized(
                "invalid GitHub OAuth token format (expected gho_/ghu_/ghp_/github_pat_ prefix)",
            ));
        }

        let oauth_app = resolve_github_oauth_app(oidc);
        if oauth_app.is_none() && !oidc.allow_unverified_github_pat {
            return Err(AuthError::unauthorized(
                "GitHub OAuth requires github_client_id + github_client_secret for audience verification (or explicit allow_unverified_github_pat = true)",
            ));
        }

        let cache_scope = oauth_app
            .as_ref()
            .map(|(cid, _)| cid.as_str())
            .unwrap_or("pat");
        let token_hash = hash_token_hex(&format!("{cache_scope}:{token}"));
        let cached_valid = {
            let cache = self.oauth_valid_cache.read().await;
            cache
                .get(&token_hash)
                .filter(|c| c.fetched_at.elapsed() < OAUTH_CACHE_TTL)
                .cloned()
        };

        let ident = if let Some(valid) = cached_valid {
            valid
        } else {
            let cached_neg = {
                let cache = self.oauth_negative_cache.read().await;
                cache
                    .get(&token_hash)
                    .filter(|c| c.fetched_at.elapsed() < OAUTH_NEGATIVE_CACHE_TTL)
                    .cloned()
            };
            if let Some(neg) = cached_neg {
                return Err(AuthError::unauthorized(neg.reason));
            }

            self.acquire_github_probe_slot(client_ip).await?;

            let id_num: u64 = if let Some((client_id, client_secret)) = oauth_app {
                validate_github_client_id(&client_id)?;
                // Verify audience binding: token MUST belong to this configured GitHub OAuth app.
                let check_url = format!("https://api.github.com/applications/{client_id}/token");
                let resp = self
                    .http
                    .post(&check_url)
                    .header(header::USER_AGENT, "ae-infra-oidc")
                    .header(header::ACCEPT, "application/vnd.github+json")
                    .basic_auth(&client_id, Some(&client_secret))
                    .json(&json!({ "access_token": token }))
                    .send()
                    .await
                    .map_err(|e| {
                        AuthError::unauthorized(format!("GitHub OAuth check failed: {e}"))
                    })?;
                if !resp.status().is_success() {
                    let reason = format!(
                        "GitHub rejected OAuth token for configured app (HTTP {})",
                        resp.status().as_u16()
                    );
                    self.insert_oauth_negative_bounded(
                        token_hash,
                        CachedOAuthNegative {
                            fetched_at: Instant::now(),
                            reason: reason.clone(),
                        },
                    )
                    .await;
                    return Err(AuthError::unauthorized(reason));
                }
                let app_val: serde_json::Value = resp.json().await.map_err(|e| {
                    AuthError::unauthorized(format!("Invalid GitHub app token JSON: {e}"))
                })?;
                app_val
                    .pointer("/user/id")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| {
                        AuthError::unauthorized("GitHub app token response missing /user/id")
                    })?
            } else {
                // Explicitly opted-in unverified PAT mode (`allow_unverified_github_pat = true`).
                let resp = self
                    .http
                    .get("https://api.github.com/user")
                    .header(header::USER_AGENT, "ae-infra-oidc")
                    .header(header::ACCEPT, "application/vnd.github+json")
                    .bearer_auth(token)
                    .send()
                    .await
                    .map_err(|e| {
                        AuthError::unauthorized(format!("GitHub OAuth check failed: {e}"))
                    })?;
                if !resp.status().is_success() {
                    let reason = format!(
                        "GitHub rejected OAuth token (HTTP {})",
                        resp.status().as_u16()
                    );
                    self.insert_oauth_negative_bounded(
                        token_hash,
                        CachedOAuthNegative {
                            fetched_at: Instant::now(),
                            reason: reason.clone(),
                        },
                    )
                    .await;
                    return Err(AuthError::unauthorized(reason));
                }
                let user_val: serde_json::Value = resp.json().await.map_err(|e| {
                    AuthError::unauthorized(format!("Invalid GitHub user JSON: {e}"))
                })?;
                user_val
                    .get("id")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| AuthError::unauthorized("GitHub user response missing id"))?
            };

            // Always fetch verified emails from /user/emails instead of trusting unverified /user.email.
            let mut verified_email = None;
            if let Ok(er) = self
                .http
                .get("https://api.github.com/user/emails")
                .header(header::USER_AGENT, "ae-infra-oidc")
                .header(header::ACCEPT, "application/vnd.github+json")
                .bearer_auth(token)
                .send()
                .await
            {
                if er.status().is_success() {
                    if let Ok(arr) = er.json::<Vec<serde_json::Value>>().await {
                        verified_email = arr
                            .iter()
                            .find(|e| {
                                e.get("primary").and_then(|v| v.as_bool()).unwrap_or(false)
                                    && e.get("verified")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false)
                            })
                            .or_else(|| {
                                arr.iter().find(|e| {
                                    e.get("verified")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false)
                                })
                            })
                            .and_then(|e| e.get("email").and_then(|v| v.as_str()))
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                    }
                }
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let created = CachedOAuthIdentity {
                fetched_at: Instant::now(),
                expires_at_unix: now_unix.saturating_add(OAUTH_CACHE_TTL.as_secs() as i64),
                sub: format!("github:{id_num}"),
                verified_email,
            };
            self.insert_oauth_valid_bounded(token_hash, created.clone())
                .await;
            created
        };

        // Use only the immutable numeric GitHub user ID (`github:{id}`), never mutable `github:{login}`.
        let extra_subjects = vec![ident.sub.clone()];
        let email_verified = ident.verified_email.is_some();
        authorize_identity(
            oidc,
            &ident.sub,
            &extra_subjects,
            ident.verified_email,
            email_verified,
            Vec::new(),
            false,
            Some("github"),
            Some(ident.expires_at_unix),
        )
    }

    pub async fn verify_jwt(
        &self,
        token: &str,
        oidc: &InfraOidcConfig,
    ) -> Result<TenantContext, AuthError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(AuthError::unauthorized("malformed JWT"));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| AuthError::unauthorized("invalid JWT header encoding"))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| AuthError::unauthorized("invalid JWT payload encoding"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| AuthError::unauthorized("invalid JWT signature encoding"))?;

        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| AuthError::unauthorized("invalid JWT header JSON"))?;
        let unverified_claims: JwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AuthError::unauthorized("invalid JWT payload JSON"))?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        // Resolve which trusted OIDC issuer matches this token's `iss` claim.
        let matched = select_trusted_issuer(oidc, unverified_claims.iss.as_deref())?;

        match header.alg.as_str() {
            "HS256" => {
                if !matched.allow_hs256 {
                    return Err(AuthError::unauthorized(
                        "HS256 is only permitted on the primary issuer when an HS256 secret is explicitly configured and no JWKS/asymmetric IdP is in use",
                    ));
                }
                let secret = resolve_hs256_secret(oidc).ok_or_else(|| {
                    AuthError::unauthorized("HS256 JWT received but no HS256 secret is configured")
                })?;
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                hmac::verify(&key, signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| AuthError::unauthorized("invalid HS256 JWT signature"))?;
            }
            "RS256" => {
                let keys = self
                    .fetch_jwks_for(&matched.issuer_url, matched.jwks_uri.as_deref())
                    .await?;
                let rsa_keys: Vec<&JwkKey> = keys
                    .iter()
                    .filter(|k| {
                        k.kty == "RSA"
                            && (header.kid.is_none() || k.kid == header.kid)
                            && k.n.is_some()
                            && k.e.is_some()
                    })
                    .collect();

                if rsa_keys.is_empty() {
                    return Err(AuthError::unauthorized("no matching RSA JWK found for token"));
                }

                let mut verified = false;
                for jwk in rsa_keys {
                    let (Some(n_b64), Some(e_b64)) = (&jwk.n, &jwk.e) else {
                        continue;
                    };
                    let Ok(n) = URL_SAFE_NO_PAD.decode(n_b64) else {
                        continue;
                    };
                    let Ok(e) = URL_SAFE_NO_PAD.decode(e_b64) else {
                        continue;
                    };
                    let pk = RsaPublicKeyComponents { n, e };
                    if pk
                        .verify(
                            &RSA_PKCS1_2048_8192_SHA256,
                            signing_input.as_bytes(),
                            &sig_bytes,
                        )
                        .is_ok()
                    {
                        verified = true;
                        break;
                    }
                }
                if !verified {
                    return Err(AuthError::unauthorized("invalid RS256 JWT signature"));
                }
            }
            other => {
                return Err(AuthError::unauthorized(format!(
                    "unsupported JWT alg '{other}'"
                )));
            }
        }

        let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AuthError::unauthorized("invalid JWT claims JSON"))?;

        if claims.sub.trim().is_empty() {
            return Err(AuthError::unauthorized("JWT missing non-empty 'sub' claim"));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let exp = claims
            .exp
            .ok_or_else(|| AuthError::unauthorized("JWT missing required 'exp' claim"))?;
        if now > exp + CLOCK_SKEW_SECS {
            return Err(AuthError::unauthorized("JWT has expired"));
        }
        if let Some(nbf) = claims.nbf {
            if now + CLOCK_SKEW_SECS < nbf {
                return Err(AuthError::unauthorized("JWT is not yet valid (nbf)"));
            }
        }

        let expected_iss = normalize_issuer_url(&matched.issuer_url);
        let actual_iss = normalize_issuer_url(claims.iss.as_deref().unwrap_or(""));
        if expected_iss.is_empty() || actual_iss != expected_iss {
            return Err(AuthError::unauthorized("JWT issuer mismatch"));
        }

        let expected_aud = matched
            .expected_audience
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                AuthError::unauthorized(
                    "OIDC audience/client_id is not configured for matched issuer",
                )
            })?;
        let matches_aud = match &claims.aud {
            Some(serde_json::Value::String(s)) => s == expected_aud,
            Some(serde_json::Value::Array(arr)) => {
                arr.iter().any(|v| v.as_str() == Some(expected_aud))
            }
            _ => false,
        };
        if !matches_aud {
            return Err(AuthError::unauthorized("JWT audience mismatch"));
        }

        let mut groups = claims.groups;
        for r in claims.roles {
            if !groups.contains(&r) {
                groups.push(r);
            }
        }

        // Scope tenant_id / subject for secondary trusted_providers using canonical issuer scope
        // (`<provider>:<sha256(issuer_url)[..12]>:<sub>`) so distinct IdPs sharing a provider label never collide.
        let scoped_sub = match matched.provider_scope {
            Some(ref scope) => format!("{scope}:{}", claims.sub),
            None => claims.sub.clone(),
        };
        let subs = vec![scoped_sub.clone()];
        let email_verified = claims.email_verified == Some(true);
        authorize_identity(
            oidc,
            &scoped_sub,
            &subs,
            claims.email,
            email_verified,
            groups,
            matched.is_primary,
            matched.provider_scope.as_deref(),
            Some(exp),
        )
    }
}

fn hash_token_hex(token: &str) -> String {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(token.as_bytes());
    let digest = ctx.finish();
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn normalize_issuer_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Ok(url) = reqwest::Url::parse(trimmed) {
        let scheme = url.scheme().to_ascii_lowercase();
        if let Some(host) = url.host_str() {
            let host_lower = host.to_ascii_lowercase();
            let port_str = match (scheme.as_str(), url.port()) {
                ("https", Some(443)) | ("http", Some(80)) | (_, None) => String::new(),
                (_, Some(p)) => format!(":{p}"),
            };
            let path = url.path().trim_end_matches('/');
            return format!("{scheme}://{host_lower}{port_str}{path}");
        }
    }
    trimmed.to_string()
}

/// Canonical collision-free scope prefix for a secondary `TrustedIdentityProvider`:
/// `<sanitized_provider>:<sha256(normalized_issuer_url)[..12]>`.
pub fn canonical_issuer_scope(provider: &str, issuer_url: &str) -> String {
    let label: String = provider
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_matches('-');
    let label = if label.is_empty() { "oidc" } else { label };
    let normalized = normalize_issuer_url(issuer_url);
    let hash = hash_token_hex(&normalized);
    format!("{label}:{}", &hash[..12])
}

struct MatchedIssuer {
    issuer_url: String,
    expected_audience: Option<String>,
    jwks_uri: Option<String>,
    provider_scope: Option<String>,
    is_primary: bool,
    allow_hs256: bool,
}

fn non_empty_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn is_well_known_asymmetric_issuer(issuer_url: &str) -> bool {
    if let Ok(url) = reqwest::Url::parse(issuer_url.trim()) {
        if let Some(host) = url
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        {
            if host == "accounts.google.com"
                || host == "gitlab.com"
                || host.ends_with(".gitlab.com")
                || host == "login.microsoftonline.com"
                || host == "sts.windows.net"
                || host == "github.com"
                || host == "token.actions.githubusercontent.com"
                || host.ends_with(".okta.com")
                || host.ends_with(".auth0.com")
            {
                return true;
            }
        }
    }
    false
}

fn select_trusted_issuer(
    oidc: &InfraOidcConfig,
    token_iss: Option<&str>,
) -> Result<MatchedIssuer, AuthError> {
    let actual = normalize_issuer_url(token_iss.unwrap_or(""));
    if actual.is_empty() {
        return Err(AuthError::unauthorized("JWT missing required 'iss' claim"));
    }

    let primary = normalize_issuer_url(&oidc.issuer_url);
    if !primary.is_empty() && actual == primary {
        let expected_audience = non_empty_opt(oidc.audience.as_deref())
            .or_else(|| non_empty_opt(Some(oidc.client_id.as_str())));
        // Default RS256/JWKS-only! Permit HS256 ONLY on the primary issuer when an HS256 secret
        // is explicitly configured, jwks_uri is unset, and the issuer is not a well-known asymmetric IdP.
        let allow_hs256 = resolve_hs256_secret(oidc).is_some()
            && non_empty_opt(oidc.jwks_uri.as_deref()).is_none()
            && !is_well_known_asymmetric_issuer(&oidc.issuer_url);
        return Ok(MatchedIssuer {
            issuer_url: oidc.issuer_url.clone(),
            expected_audience,
            jwks_uri: oidc.jwks_uri.clone(),
            provider_scope: None,
            is_primary: true,
            allow_hs256,
        });
    }

    for tp in &oidc.trusted_providers {
        if !tp.enabled {
            continue;
        }
        let tp_iss = normalize_issuer_url(&tp.issuer_url);
        if !tp_iss.is_empty() && actual == tp_iss {
            let expected_audience = non_empty_opt(tp.audience.as_deref())
                .or_else(|| non_empty_opt(tp.client_id.as_deref()))
                .or_else(|| non_empty_opt(oidc.audience.as_deref()));
            let scope = canonical_issuer_scope(&tp.provider, &tp.issuer_url);
            // NEVER permit HS256 for any secondary trusted_provider (RS256/JWKS only!).
            return Ok(MatchedIssuer {
                issuer_url: tp.issuer_url.clone(),
                expected_audience,
                jwks_uri: tp.jwks_uri.clone(),
                provider_scope: Some(scope),
                is_primary: false,
                allow_hs256: false,
            });
        }
    }

    Err(AuthError::unauthorized(format!(
        "JWT issuer '{actual}' is not in this Infra's trusted providers"
    )))
}

/// Validate GitHub OAuth / PAT token format before consuming rate-limit slots or querying api.github.com.
/// Accepts `gho_`, `ghu_`, `ghp_`, and `github_pat_` prefixes with ASCII alphanumeric/`_` bodies of reasonable length.
pub fn is_valid_github_token_format(token: &str) -> bool {
    let body = if let Some(rest) = token.strip_prefix("github_pat_") {
        rest
    } else if let Some(rest) = token
        .strip_prefix("gho_")
        .or_else(|| token.strip_prefix("ghu_"))
        .or_else(|| token.strip_prefix("ghp_"))
    {
        rest
    } else {
        return false;
    };
    (16..=244).contains(&body.len())
        && body.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn email_matches_issuer_scoped_list(
    list: &[String],
    verified_email: Option<&str>,
    is_primary_issuer: bool,
    issuer_scope: Option<&str>,
    oidc: &InfraOidcConfig,
) -> bool {
    let Some(em) = verified_email else {
        return false;
    };
    if is_primary_issuer {
        // INFRA-R5-M2: Primary-issuer verified emails must never match reserved secondary-namespaced
        // entries (`github:...`, configured `<scope>:...`, or generic `<label>:<12hex>:...`).
        if is_reserved_secondary_namespace(em, oidc) {
            return false;
        }
        list.iter()
            .any(|entry| !is_reserved_secondary_namespace(entry, oidc) && entry.eq_ignore_ascii_case(em))
    } else if let Some(scope) = issuer_scope {
        let scoped = format!("{scope}:{em}");
        list.iter().any(|entry| entry.eq_ignore_ascii_case(&scoped))
    } else {
        false
    }
}

/// Returns `true` if `value` falls into a reserved secondary-provider namespace:
/// - `github:...`
/// - any configured `trusted_providers` canonical scope `<scope>:...`
/// - any generic `<label>:<12-hex-chars>:...` canonical secondary scope pattern (so even removed
///   secondary providers' stale allowlist/admin entries remain isolated from primary-issuer claims).
fn is_reserved_secondary_namespace(value: &str, oidc: &InfraOidcConfig) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    if lower.starts_with("github:") {
        return true;
    }
    for tp in &oidc.trusted_providers {
        let scope = canonical_issuer_scope(&tp.provider, &tp.issuer_url);
        if lower.starts_with(&format!("{scope}:")) {
            return true;
        }
    }
    if let Some((label, rest)) = lower.split_once(':') {
        if !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            if let Some((hash_part, _)) = rest.split_once(':') {
                if hash_part.len() == 12 && hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
                    return true;
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn authorize_identity(
    oidc: &InfraOidcConfig,
    primary_sub: &str,
    all_subs: &[String],
    email: Option<String>,
    email_verified: bool,
    groups: Vec<String>,
    is_primary_issuer: bool,
    issuer_scope: Option<&str>,
    exp: Option<i64>,
) -> Result<TenantContext, AuthError> {
    // INFRA-R4-M4 / INFRA-R5-M2: Prevent primary-issuer subjects from colliding with reserved
    // secondary provider/GitHub namespaces (`github:`, configured `<scope>:`, or `<label>:<12hex>:`).
    if is_primary_issuer
        && (is_reserved_secondary_namespace(primary_sub, oidc)
            || all_subs
                .iter()
                .any(|cand| is_reserved_secondary_namespace(cand, oidc)))
    {
        return Err(AuthError::forbidden(
            "OIDC subject uses a reserved secondary provider namespace prefix",
        ));
    }
    let has_explicit_admins = !oidc.admin_subjects.is_empty()
        || !oidc.admin_emails.is_empty()
        || !oidc.admin_groups.is_empty();
    let has_user_allowlist = !oidc.admin_subjects.is_empty()
        || !oidc.admin_emails.is_empty()
        || !oidc.allowed_subjects.is_empty()
        || !oidc.allowed_emails.is_empty();
    let has_member_allowlist =
        !oidc.allowed_subjects.is_empty() || !oidc.allowed_emails.is_empty();
    let has_any_allowlist = has_explicit_admins || has_member_allowlist;

    if !has_any_allowlist && !oidc.allow_open_idp_tenants {
        return Err(AuthError::forbidden(
            "OIDC access denied: no allowlist configured and allow_open_idp_tenants is false",
        ));
    }

    let verified_email = if email_verified {
        email.as_deref()
    } else {
        None
    };

    let admin_sub_match = oidc
        .admin_subjects
        .iter()
        .any(|s| all_subs.iter().any(|cand| cand == s));
    // INFRA-R3-M2 / INFRA-R5-M2: Scope admin_emails and allowed_emails to the primary issuer unless
    // explicitly prefixed with `<issuer_scope>:<email>` for secondary trusted_providers / GitHub OAuth,
    // and never allow primary-issuer emails to match reserved secondary-namespaced entries.
    let admin_email_match = email_matches_issuer_scoped_list(
        &oidc.admin_emails,
        verified_email,
        is_primary_issuer,
        issuer_scope,
        oidc,
    );
    // Issuer-bound admin_groups: unscoped group names only match the primary issuer;
    // secondary issuers must match an explicitly issuer-scoped `<scope>:<group>` entry;
    // primary-issuer group/role values must never match reserved secondary-namespaced entries.
    let admin_group_match = if is_primary_issuer {
        groups.iter().any(|g| {
            !is_reserved_secondary_namespace(g, oidc)
                && oidc
                    .admin_groups
                    .iter()
                    .any(|ag| !is_reserved_secondary_namespace(ag, oidc) && ag == g)
        })
    } else if let Some(scope) = issuer_scope {
        groups.iter().any(|g| {
            let scoped_group = format!("{scope}:{g}");
            oidc.admin_groups.iter().any(|ag| ag == &scoped_group)
        })
    } else {
        false
    };
    let is_explicit_admin = admin_sub_match || admin_email_match || admin_group_match;

    let member_sub_match = oidc
        .allowed_subjects
        .iter()
        .any(|s| all_subs.iter().any(|cand| cand == s));
    let member_email_match = email_matches_issuer_scoped_list(
        &oidc.allowed_emails,
        verified_email,
        is_primary_issuer,
        issuer_scope,
        oidc,
    );
    let is_member_match = member_sub_match || member_email_match;

    if !is_explicit_admin && !is_member_match {
        if !(oidc.allow_open_idp_tenants && !has_user_allowlist) {
            return Err(AuthError::forbidden(
                "OIDC/OAuth account is not authorized on this Infra",
            ));
        }
    }

    // INFRA-R3-M2: Never auto-promote allowed_subjects / allowed_emails members to admin
    // when admin_* lists are empty; admin privileges require an explicit admin_* match.
    let is_admin = is_explicit_admin;

    Ok(TenantContext {
        tenant_id: primary_sub.to_string(),
        is_admin,
        auth_mode: InfraAuthMode::Oidc,
        subject: Some(primary_sub.to_string()),
        email: verified_email.map(String::from),
        groups,
        exp,
    })
}

impl Default for OidcVerifier {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_github_client_id(client_id: &str) -> Result<(), AuthError> {
    let trimmed = client_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AuthError::unauthorized(
            "invalid github_client_id configuration",
        ));
    }
    Ok(())
}

fn resolve_github_oauth_app(oidc: &InfraOidcConfig) -> Option<(String, String)> {
    let client_id = non_empty_opt(oidc.github_client_id.as_deref()).or_else(|| {
        oidc.trusted_providers
            .iter()
            .find(|p| p.enabled && p.provider.eq_ignore_ascii_case("github"))
            .and_then(|p| non_empty_opt(p.client_id.as_deref()))
    })?;
    let client_secret = non_empty_opt(oidc.github_client_secret.as_deref()).or_else(|| {
        oidc.github_client_secret_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|env_name| std::env::var(env_name).ok())
            .filter(|v| !v.is_empty())
    })?;
    Some((client_id, client_secret))
}

fn resolve_hs256_secret(oidc: &InfraOidcConfig) -> Option<String> {
    if let Some(s) = oidc.hs256_secret.as_deref().filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    if let Some(env_name) = oidc.hs256_secret_env.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(val) = std::env::var(env_name) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn resolve_pairing_token(auth: &InfraAuthConfig) -> Option<String> {
    if let Some(tok) = auth.pairing_token.as_deref().filter(|s| !s.is_empty()) {
        return Some(tok.to_string());
    }
    if let Some(env_name) = auth.pairing_token_env.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(val) = std::env::var(env_name) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn extract_bearer_token(parts: &Parts) -> Option<&str> {
    let raw = parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

/// Resolve `TenantContext` for a request against the current `InfraAuthConfig`.
pub async fn authenticate_request(
    parts: &Parts,
    state: &InfraAppState,
) -> Result<TenantContext, AuthError> {
    let cfg = state.config.read().await.clone();
    let auth_cfg = &cfg.auth;

    match auth_cfg.mode {
        InfraAuthMode::Disabled => {
            // INFRA-R2-C1: Block drive-by browser CSRF/CORS mutations against default loopback Disabled nodes.
            if matches!(
                parts.method,
                Method::POST | Method::PUT | Method::DELETE | Method::PATCH
            ) {
                let mut origin_explicitly_allowed = false;
                if let Some(origin_hdr) = parts.headers.get(header::ORIGIN) {
                    let origin_str = origin_hdr.to_str().map_err(|_| {
                        AuthError::forbidden("invalid Origin header on mutating request")
                    })?;
                    if !is_allowed_cors_origin(
                        origin_str,
                        cfg.public_url.as_deref(),
                        &cfg.allowed_cors_origins,
                    ) {
                        return Err(AuthError::forbidden(
                            "cross-origin mutating request rejected in disabled auth mode",
                        ));
                    }
                    origin_explicitly_allowed = true;
                }
                if let Some(sfs_hdr) = parts.headers.get("sec-fetch-site") {
                    let sfs = sfs_hdr.to_str().map_err(|_| {
                        AuthError::forbidden("invalid Sec-Fetch-Site header on mutating request")
                    })?;
                    if sfs.trim().eq_ignore_ascii_case("cross-site") && !origin_explicitly_allowed {
                        return Err(AuthError::forbidden(
                            "cross-site mutating request rejected in disabled auth mode",
                        ));
                    }
                }
            }
            Ok(TenantContext {
                tenant_id: "shared".to_string(),
                is_admin: true,
                auth_mode: InfraAuthMode::Disabled,
                subject: None,
                email: None,
                groups: vec!["admins".to_string()],
                exp: None,
            })
        }
        InfraAuthMode::PairingToken => {
            let expected = resolve_pairing_token(auth_cfg).ok_or_else(|| {
                AuthError::unauthorized("pairing_token auth enabled but no token is configured")
            })?;
            let provided = extract_bearer_token(parts)
                .ok_or_else(|| AuthError::unauthorized("missing Authorization: Bearer token"))?;
            let valid = provided.as_bytes().len() == expected.as_bytes().len()
                && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()));
            if !valid {
                return Err(AuthError::unauthorized("invalid pairing token"));
            }
            Ok(TenantContext {
                tenant_id: "owner".to_string(),
                is_admin: true,
                auth_mode: InfraAuthMode::PairingToken,
                subject: Some("owner".to_string()),
                email: None,
                groups: vec!["admins".to_string()],
                exp: None,
            })
        }
        InfraAuthMode::Oidc => {
            let oidc = auth_cfg.oidc.as_ref().ok_or_else(|| {
                AuthError::unauthorized("oidc auth enabled but auth.oidc config is missing")
            })?;
            let token = extract_bearer_token(parts)
                .ok_or_else(|| AuthError::unauthorized("missing Authorization: Bearer token"))?;
            let client_ip = parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            state
                .oidc_verifier
                .verify_bearer_with_client_ip(token, oidc, &client_ip)
                .await
        }
    }
}

/// Axum extractor that resolves the authenticated `TenantContext`.
pub struct AuthenticatedTenant(pub TenantContext);

impl FromRequestParts<InfraAppState> for AuthenticatedTenant {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &InfraAppState,
    ) -> Result<Self, Self::Rejection> {
        let ctx = authenticate_request(parts, state).await?;
        Ok(Self(ctx))
    }
}

/// Axum extractor that requires an Infra administrator (`is_admin == true`).
pub struct RequireAdmin(pub TenantContext);

impl FromRequestParts<InfraAppState> for RequireAdmin {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &InfraAppState,
    ) -> Result<Self, Self::Rejection> {
        let ctx = authenticate_request(parts, state).await?;
        if !ctx.is_admin {
            return Err(AuthError::forbidden(
                "forbidden: infra admin privileges required",
            ));
        }
        Ok(Self(ctx))
    }
}

/// Sign an HS256 JWT (primarily for testing and local dev tooling).
pub fn sign_hs256_jwt(claims: &JwtClaims, secret: &str) -> String {
    let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
    let payload_json = serde_json::to_string(claims).expect("serialize claims");
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let sig = hmac::sign(&key, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{sig_b64}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::TrustedIdentityProvider;

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn generate_ephemeral_rsa_keypair() -> Option<(ring::signature::RsaKeyPair, JwkKey)> {
        let der = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-outform",
                "DER",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())?
            .stdout;
        let kp = ring::signature::RsaKeyPair::from_pkcs8(&der).ok()?;
        let pub_comps = kp.public().as_ref();
        // Extract modulus and exponent via ring's RsaPublicKeyComponents::from(kp.public())?
        // Instead use openssl -pubout -text to extract n & e cleanly.
        let mut child = std::process::Command::new("openssl")
            .args(["pkey", "-inform", "DER", "-pubout", "-text", "-noout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        {
            use std::io::Write;
            child.stdin.as_mut()?.write_all(&der).ok()?;
        }
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            return None;
        }
        let _ = pub_comps;
        let text = String::from_utf8(out.stdout).ok()?;
        let after_mod = text.split("Modulus:").nth(1)?;
        let mod_block = after_mod.split("Exponent:").next()?;
        let hex_digits: String = mod_block
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        let mut mod_bytes = Vec::with_capacity(hex_digits.len() / 2);
        for chunk in hex_digits.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(chunk).ok()?;
            mod_bytes.push(u8::from_str_radix(s, 16).ok()?);
        }
        while mod_bytes.first() == Some(&0) {
            mod_bytes.remove(0);
        }
        let e_bytes: [u8; 3] = [0x01, 0x00, 0x01]; // 65537
        let jwk = JwkKey {
            kid: Some("test-rsa-kid".into()),
            kty: "RSA".into(),
            n: Some(URL_SAFE_NO_PAD.encode(&mod_bytes)),
            e: Some(URL_SAFE_NO_PAD.encode(e_bytes)),
        };
        Some((kp, jwk))
    }

    fn sign_rs256_jwt(claims: &JwtClaims, kp: &ring::signature::RsaKeyPair, kid: &str) -> String {
        let header_json = format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#);
        let payload_json = serde_json::to_string(claims).expect("serialize claims");
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let rng = ring::rand::SystemRandom::new();
        let mut sig = vec![0u8; kp.public().modulus_len()];
        kp.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &rng,
            signing_input.as_bytes(),
            &mut sig,
        )
        .expect("sign rs256");
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
        format!("{signing_input}.{sig_b64}")
    }

    #[tokio::test]
    async fn rbac_separates_explicit_admins_from_sandboxed_members_and_supports_multi_issuer() {
        let secret = "test-shared-hs256-secret";
        let partner_iss = "https://auth.partner.local";
        let partner_scope = canonical_issuer_scope("partner", partner_iss);
        let oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "auto-entity-client".into(),
            admin_groups: vec!["infra-admins".into()],
            admin_emails: vec!["owner@example.com".into()],
            admin_subjects: vec!["sub-owner".into()],
            allowed_emails: vec!["friend@example.com".into()],
            allowed_subjects: vec![format!("{partner_scope}:sub-friend")],
            trusted_providers: vec![
                TrustedIdentityProvider {
                    provider: "partner".into(),
                    issuer_url: partner_iss.into(),
                    client_id: Some("partner-client".into()),
                    audience: None,
                    jwks_uri: None,
                    enabled: true,
                },
                TrustedIdentityProvider {
                    provider: "custom_oidc".into(),
                    issuer_url: "https://idp-a.example.org".into(),
                    client_id: Some("client-a".into()),
                    audience: None,
                    jwks_uri: None,
                    enabled: true,
                },
                TrustedIdentityProvider {
                    provider: "custom_oidc".into(),
                    issuer_url: "https://idp-b.example.org".into(),
                    client_id: Some("client-b".into()),
                    audience: None,
                    jwks_uri: None,
                    enabled: true,
                },
            ],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };
        let verifier = OidcVerifier::new();
        let future_exp = now_secs() + 3600;

        // 1. Owner via Primary (HS256 explicitly configured on primary without jwks_uri) -> Admin
        let owner_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-owner".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("auto-entity-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("owner@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let owner_ctx = verifier.verify_bearer(&owner_jwt, &oidc).await.unwrap();
        assert!(owner_ctx.is_admin);
        assert_eq!(owner_ctx.tenant_id, "sub-owner");
        assert_eq!(owner_ctx.exp, Some(future_exp));

        // 2. HS256 MUST BE REJECTED for secondary trusted_providers (INFRA-R2-H4) -> 401
        let friend_hs256 = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-friend".into(),
                iss: Some(partner_iss.into()),
                aud: Some(json!("partner-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("friend@example.com".into()),
                email_verified: Some(true),
                groups: vec!["infra-admins".into()],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier.verify_bearer(&friend_hs256, &oidc).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 2b. Secondary trusted_provider verified via RS256 JWKS -> canonical scoped tenant_id,
        // and secondary "infra-admins" group does NOT grant primary admin!
        if let Some((rsa_kp, jwk)) = generate_ephemeral_rsa_keypair() {
            verifier
                .insert_jwks_bounded(partner_iss.to_string(), vec![jwk.clone()])
                .await;
            let friend_rs256 = sign_rs256_jwt(
                &JwtClaims {
                    sub: "sub-friend".into(),
                    iss: Some(partner_iss.into()),
                    aud: Some(json!("partner-client")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: Some("friend@example.com".into()),
                    email_verified: Some(true),
                    // Attempting to claim primary admin_groups from secondary IdP must NOT grant admin!
                    groups: vec!["infra-admins".into()],
                    roles: vec![],
                },
                &rsa_kp,
                "test-rsa-kid",
            );
            let friend_ctx = verifier.verify_bearer(&friend_rs256, &oidc).await.unwrap();
            assert!(!friend_ctx.is_admin);
            assert_eq!(friend_ctx.tenant_id, format!("{partner_scope}:sub-friend"));

            // Two secondary IdPs both labeled "custom_oidc" produce distinct tenant_ids for the same `sub`!
            let scope_a = canonical_issuer_scope("custom_oidc", "https://idp-a.example.org");
            let scope_b = canonical_issuer_scope("custom_oidc", "https://idp-b.example.org");
            assert_ne!(scope_a, scope_b);
            let mut open_multi = oidc.clone();
            open_multi.allowed_subjects.push(format!("{scope_a}:shared-sub"));
            open_multi.allowed_subjects.push(format!("{scope_b}:shared-sub"));
            verifier
                .insert_jwks_bounded("https://idp-a.example.org".into(), vec![jwk.clone()])
                .await;
            verifier
                .insert_jwks_bounded("https://idp-b.example.org".into(), vec![jwk])
                .await;
            let tok_a = sign_rs256_jwt(
                &JwtClaims {
                    sub: "shared-sub".into(),
                    iss: Some("https://idp-a.example.org".into()),
                    aud: Some(json!("client-a")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: None,
                    email_verified: None,
                    groups: vec![],
                    roles: vec![],
                },
                &rsa_kp,
                "test-rsa-kid",
            );
            let tok_b = sign_rs256_jwt(
                &JwtClaims {
                    sub: "shared-sub".into(),
                    iss: Some("https://idp-b.example.org".into()),
                    aud: Some(json!("client-b")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: None,
                    email_verified: None,
                    groups: vec![],
                    roles: vec![],
                },
                &rsa_kp,
                "test-rsa-kid",
            );
            let ctx_a = verifier.verify_bearer(&tok_a, &open_multi).await.unwrap();
            let ctx_b = verifier.verify_bearer(&tok_b, &open_multi).await.unwrap();
            assert_ne!(ctx_a.tenant_id, ctx_b.tenant_id);
        }

        // 3. Stranger from Primary -> 403 Forbidden
        let stranger_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-stranger".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("auto-entity-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("stranger@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let err = verifier.verify_bearer(&stranger_jwt, &oidc).await.unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // 4. Untrusted issuer -> 401 Unauthorized
        let rogue_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-owner".into(),
                iss: Some("https://evil.example.com".into()),
                aud: Some(json!("auto-entity-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("owner@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let err = verifier.verify_bearer(&rogue_jwt, &oidc).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn github_oauth_rejects_unverified_pat_by_default_and_bounds_caches() {
        let verifier = OidcVerifier::new();
        let oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            allow_github_oauth: true,
            allow_unverified_github_pat: false,
            ..Default::default()
        };
        // Without github_client_id + github_client_secret and allow_unverified_github_pat=false,
        // raw opaque GitHub tokens are rejected immediately with 401 (confused-deputy defense).
        let err = verifier
            .verify_bearer("gho_fake_third_party_token", &oidc)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(err.message.contains("github_client_id"));

        // Verify JWKS and OAuth caches enforce hard bounds.
        for i in 0..(MAX_JWKS_CACHE_ENTRIES + 20) {
            verifier
                .insert_jwks_bounded(format!("https://idp-{i}.example.com"), vec![])
                .await;
        }
        assert!(verifier.jwks_cache.read().await.len() <= MAX_JWKS_CACHE_ENTRIES);

        for i in 0..(MAX_OAUTH_NEGATIVE_CACHE_ENTRIES + 40) {
            verifier
                .insert_oauth_negative_bounded(
                    format!("tok-{i}"),
                    CachedOAuthNegative {
                        fetched_at: Instant::now(),
                        reason: "bad".into(),
                    },
                )
                .await;
        }
        assert!(
            verifier.oauth_negative_cache.read().await.len() <= MAX_OAUTH_NEGATIVE_CACHE_ENTRIES
        );
    }

    #[tokio::test]
    async fn oidc_hardening_rejects_missing_exp_nbf_bad_aud_unverified_email_empty_allowlist_and_cross_issuer_collision() {
        let secret = "test-hardening-secret-32bytes";
        let verifier = OidcVerifier::new();
        let future_exp = now_secs() + 3600;

        let base_oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "primary-client".into(),
            admin_emails: vec!["admin@example.com".into()],
            admin_subjects: vec!["sub-admin".into()],
            allowed_emails: vec!["member@example.com".into()],
            trusted_providers: vec![TrustedIdentityProvider {
                provider: "partner".into(),
                issuer_url: "https://auth.partner.local".into(),
                client_id: Some("partner-client".into()),
                audience: None,
                jwks_uri: None,
                enabled: true,
            }],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };

        // 1. Missing exp -> 401
        let no_exp = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("primary-client")),
                exp: None,
                nbf: None,
                email: Some("admin@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier.verify_bearer(&no_exp, &base_oidc).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 2. Future nbf -> 401
        let future_nbf = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("primary-client")),
                exp: Some(future_exp),
                nbf: Some(now_secs() + 600),
                email: Some("admin@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier.verify_bearer(&future_nbf, &base_oidc).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 3. Wrong aud -> 401
        let wrong_aud = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("other-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("admin@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier.verify_bearer(&wrong_aud, &base_oidc).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 4. Unverified email cannot match admin_emails / allowed_emails -> 403
        let unverified_email = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-unlisted".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("primary-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("admin@example.com".into()),
                email_verified: Some(false),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier
                .verify_bearer(&unverified_email, &base_oidc)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Sub-based matching still works when email_verified is absent
        let sub_only = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("primary-client")),
                exp: Some(future_exp),
                nbf: None,
                email: None,
                email_verified: None,
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert!(verifier.verify_bearer(&sub_only, &base_oidc).await.unwrap().is_admin);

        // 5. Empty allowlists fail closed (403) unless allow_open_idp_tenants = true
        let empty_oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "primary-client".into(),
            hs256_secret: Some(secret.into()),
            allow_open_idp_tenants: false,
            ..Default::default()
        };
        let valid_user = sign_hs256_jwt(
            &JwtClaims {
                sub: "some-user".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("primary-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("user@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier.verify_bearer(&valid_user, &empty_oidc).await.unwrap_err().status,
            StatusCode::FORBIDDEN
        );

        let mut open_oidc = empty_oidc.clone();
        open_oidc.allow_open_idp_tenants = true;
        let open_ctx = verifier.verify_bearer(&valid_user, &open_oidc).await.unwrap();
        assert!(!open_ctx.is_admin);
        assert_eq!(open_ctx.tenant_id, "some-user");

        // 6. Cross-issuer `sub` collision: secondary provider using HS256 is rejected with 401
        // (and even under RS256 its canonical scope `<provider>:<hash>:sub-admin` cannot match primary's `sub-admin`!).
        let cross_issuer_spoof = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://auth.partner.local".into()),
                aud: Some(json!("partner-client")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("spoof@evil.example".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier
                .verify_bearer(&cross_issuer_spoof, &base_oidc)
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        // 7. HS256 rejected for asymmetric issuers (Google / jwks_uri configured) -> 401
        let google_oidc = InfraOidcConfig {
            issuer_url: "https://accounts.google.com".into(),
            client_id: "google-client".into(),
            admin_subjects: vec!["sub-admin".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };
        let google_hs256 = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-admin".into(),
                iss: Some("https://accounts.google.com".into()),
                aud: Some(json!("google-client")),
                exp: Some(future_exp),
                nbf: None,
                email: None,
                email_verified: None,
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier
                .verify_bearer(&google_hs256, &google_oidc)
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        let jwks_oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "primary-client".into(),
            jwks_uri: Some("https://auth.primary.local/jwks.json".into()),
            admin_subjects: vec!["sub-admin".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };
        assert_eq!(
            verifier
                .verify_bearer(&sub_only, &jwks_oidc)
                .await
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn github_token_format_and_per_ip_rate_limiter_isolate_clients_and_bound_map() {
        assert!(is_valid_github_token_format("gho_1234567890abcdef123456"));
        assert!(is_valid_github_token_format("ghu_abcdef1234567890ABCD"));
        assert!(is_valid_github_token_format("ghp_abcdef1234567890ABCD"));
        assert!(is_valid_github_token_format(
            "github_pat_11AAAAAA0_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));
        for bad in [
            "",
            "not-a-github-token",
            "gho_short",
            "gho_invalid!chars_1234567890",
            "gho_has spaces 1234567890123456",
            "ghs_1234567890abcdef123456",
        ] {
            assert!(
                !is_valid_github_token_format(bad),
                "expected '{bad}' to be rejected"
            );
        }

        let verifier = OidcVerifier::new();
        let oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            allow_github_oauth: true,
            allow_unverified_github_pat: true,
            ..Default::default()
        };

        // Invalid token format must be rejected BEFORE consuming any rate-limit slot
        for _ in 0..(GITHUB_PROBE_MAX_PER_WINDOW + 10) {
            let err = verifier
                .verify_bearer_with_client_ip("junk_not_a_token", &oidc, "198.51.100.10")
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        }
        assert!(
            verifier.github_probe_limiter.lock().await.by_ip.is_empty(),
            "malformed tokens must not consume GitHub probe rate-limit slots"
        );

        // Exhaust IP A's quota; IP A gets 429, while IP B is completely unaffected!
        for _ in 0..GITHUB_PROBE_MAX_PER_WINDOW {
            verifier
                .acquire_github_probe_slot("198.51.100.1")
                .await
                .unwrap();
        }
        assert_eq!(
            verifier
                .acquire_github_probe_slot("198.51.100.1")
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(verifier.acquire_github_probe_slot("198.51.100.2").await.is_ok());

        // INFRA-R4-M2: IPv6 addresses in the same /64 share a single bucket; distinct /64s are separate.
        let v6_verifier = OidcVerifier::new();
        for i in 0..GITHUB_PROBE_MAX_PER_WINDOW {
            v6_verifier
                .acquire_github_probe_slot(&format!("2001:db8:abcd:1234::{:x}", i + 1))
                .await
                .unwrap();
        }
        assert_eq!(
            v6_verifier
                .acquire_github_probe_slot("2001:db8:abcd:1234:ffff:ffff:ffff:9999")
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(
            v6_verifier
                .acquire_github_probe_slot("2001:db8:abcd:1235::1")
                .await
                .is_ok()
        );

        // INFRA-R4-M2: Global outbound GitHub verification cap (120/min) triggers across distinct IPs.
        let global_verifier = OidcVerifier::new();
        for i in 0..GITHUB_PROBE_GLOBAL_MAX_PER_WINDOW {
            let ip = format!("198.51.{}.{}", (i / 200) + 1, (i % 200) + 1);
            global_verifier
                .acquire_github_probe_slot(&ip)
                .await
                .unwrap();
        }
        assert_eq!(
            global_verifier
                .acquire_github_probe_slot("198.51.99.99")
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );

        // Per-IP map stays strictly bounded <= MAX_GITHUB_PROBE_IPS
        let map_verifier = OidcVerifier::new();
        for i in 0..(MAX_GITHUB_PROBE_IPS + 50) {
            let ip = format!("203.0.{}.{}", i / 250, i % 250);
            map_verifier
                .acquire_github_probe_slot_with_limits(&ip, GITHUB_PROBE_MAX_PER_WINDOW, usize::MAX)
                .await
                .unwrap();
        }
        assert!(map_verifier.github_probe_limiter.lock().await.by_ip.len() <= MAX_GITHUB_PROBE_IPS);
    }

    #[tokio::test]
    async fn emails_are_issuer_scoped_and_allowed_members_never_auto_promote_to_admin() {
        let secret = "test-m2-secret-32-bytes-long!!!!";
        let partner_iss = "https://auth.partner.local";
        let partner_scope = canonical_issuer_scope("partner", partner_iss);
        let verifier = OidcVerifier::new();
        let future_exp = now_secs() + 3600;

        // 1. When admin_* lists are empty, allowed_subjects / allowed_emails NEVER auto-promote to admin
        let members_only_oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            allowed_subjects: vec!["member-sub".into()],
            allowed_emails: vec!["member@example.com".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };
        let member_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "member-sub".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("cid")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("member@example.com".into()),
                email_verified: Some(true),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let ctx = verifier
            .verify_bearer(&member_jwt, &members_only_oidc)
            .await
            .unwrap();
        assert!(
            !ctx.is_admin,
            "allowed_subjects/allowed_emails must NEVER auto-promote to is_admin=true"
        );

        // 2. Unscoped admin_emails/allowed_emails apply ONLY to primary issuer, never secondary IdPs or GitHub
        let scoped_oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            admin_emails: vec![
                "owner@example.com".into(),
                format!("{partner_scope}:scoped-admin@example.com"),
            ],
            allowed_emails: vec![
                "user@example.com".into(),
                "github:gh-member@example.com".into(),
            ],
            ..Default::default()
        };

        // Secondary IdP presenting unscoped owner@example.com must be rejected (403), NOT admin!
        let err = authorize_identity(
            &scoped_oidc,
            &format!("{partner_scope}:sub-1"),
            &[format!("{partner_scope}:sub-1")],
            Some("owner@example.com".into()),
            true,
            vec![],
            false,
            Some(&partner_scope),
            Some(future_exp),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Secondary IdP presenting unscoped allowed_emails user@example.com must also be rejected
        let err = authorize_identity(
            &scoped_oidc,
            &format!("{partner_scope}:sub-2"),
            &[format!("{partner_scope}:sub-2")],
            Some("user@example.com".into()),
            true,
            vec![],
            false,
            Some(&partner_scope),
            Some(future_exp),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Secondary IdP presenting explicitly issuer-scoped `<scope>:<email>` DOES match admin_emails
        let sec_admin = authorize_identity(
            &scoped_oidc,
            &format!("{partner_scope}:sub-3"),
            &[format!("{partner_scope}:sub-3")],
            Some("scoped-admin@example.com".into()),
            true,
            vec![],
            false,
            Some(&partner_scope),
            Some(future_exp),
        )
        .unwrap();
        assert!(sec_admin.is_admin);

        // GitHub OAuth with scoped `github:gh-member@example.com` matches allowed_emails as non-admin
        // and carries bounded exp matching OAUTH_CACHE_TTL
        let token = "gho_cached_valid_github_token_123456";
        let mut gh_oidc = scoped_oidc.clone();
        gh_oidc.allow_github_oauth = true;
        gh_oidc.allow_unverified_github_pat = true;
        let expected_exp = now_secs() + OAUTH_CACHE_TTL.as_secs() as i64;
        let tok_hash = hash_token_hex(&format!("pat:{token}"));
        verifier
            .insert_oauth_valid_bounded(
                tok_hash,
                CachedOAuthIdentity {
                    fetched_at: Instant::now(),
                    expires_at_unix: expected_exp,
                    sub: "github:4242".into(),
                    verified_email: Some("gh-member@example.com".into()),
                },
            )
            .await;
        let gh_ctx = verifier.verify_bearer(token, &gh_oidc).await.unwrap();
        assert!(!gh_ctx.is_admin);
        assert_eq!(gh_ctx.tenant_id, "github:4242");
        assert_eq!(gh_ctx.exp, Some(expected_exp));

        // INFRA-R4-M2: Flooding negative OAuth cache MUST NOT evict valid cached user sessions!
        for i in 0..(MAX_OAUTH_NEGATIVE_CACHE_ENTRIES + 100) {
            verifier
                .insert_oauth_negative_bounded(
                    format!("bogus-tok-{i}"),
                    CachedOAuthNegative {
                        fetched_at: Instant::now(),
                        reason: "rejected".into(),
                    },
                )
                .await;
        }
        let still_cached = verifier.verify_bearer(token, &gh_oidc).await.unwrap();
        assert_eq!(still_cached.tenant_id, "github:4242");
    }

    #[tokio::test]
    async fn primary_issuer_rejects_reserved_secondary_sub_prefixes_and_trailing_dot_asymmetric_issuers() {
        let secret = "test-r4-m4-secret-32-bytes-long!";
        let partner_iss = "https://auth.partner.local";
        let partner_scope = canonical_issuer_scope("partner", partner_iss);
        let verifier = OidcVerifier::new();
        let future_exp = now_secs() + 3600;

        let oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            admin_subjects: vec![
                "github:999".into(),
                format!("{partner_scope}:partner-admin"),
            ],
            allow_open_idp_tenants: true,
            trusted_providers: vec![TrustedIdentityProvider {
                provider: "partner".into(),
                issuer_url: partner_iss.into(),
                client_id: Some("partner-cid".into()),
                audience: None,
                jwks_uri: None,
                enabled: true,
            }],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };

        // Primary issuer attempting sub = "github:999" MUST be rejected with 403
        for spoofed_sub in [
            "github:999",
            "GitHub:999",
            &format!("{partner_scope}:partner-admin"),
        ] {
            let jwt = sign_hs256_jwt(
                &JwtClaims {
                    sub: spoofed_sub.to_string(),
                    iss: Some("https://auth.primary.local".into()),
                    aud: Some(json!("cid")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: None,
                    email_verified: None,
                    groups: vec![],
                    roles: vec![],
                },
                secret,
            );
            let err = verifier.verify_bearer(&jwt, &oidc).await.unwrap_err();
            assert_eq!(
                err.status,
                StatusCode::FORBIDDEN,
                "expected primary sub '{spoofed_sub}' to be rejected"
            );
        }

        // Secondary provider / GitHub using its own scoped sub still succeeds
        let gh_admin = authorize_identity(
            &oidc,
            "github:999",
            &["github:999".into()],
            None,
            false,
            vec![],
            false,
            Some("github"),
            Some(future_exp),
        )
        .unwrap();
        assert!(gh_admin.is_admin);

        // INFRA-R4-L4: Trailing dots on well-known asymmetric issuers are still recognized (HS256 rejected)
        assert!(is_well_known_asymmetric_issuer("https://accounts.google.com."));
        assert!(is_well_known_asymmetric_issuer("https://accounts.google.com.."));
        assert!(is_well_known_asymmetric_issuer("https://corp.okta.com."));
        assert!(is_well_known_asymmetric_issuer("https://my.auth0.com."));
    }

    #[tokio::test]
    async fn r5_m2_primary_issuer_cannot_match_reserved_secondary_groups_emails_or_stale_scopes() {
        let secret = "test-r5-m2-secret-32-bytes-long!";
        let partner_iss = "https://auth.partner.local";
        let partner_scope = canonical_issuer_scope("partner", partner_iss);
        // Stale secondary provider scope (no longer listed in trusted_providers!)
        let stale_google_scope = "google:0123456789ab";
        let verifier = OidcVerifier::new();
        let future_exp = now_secs() + 3600;

        let oidc = InfraOidcConfig {
            issuer_url: "https://auth.primary.local".into(),
            client_id: "cid".into(),
            admin_groups: vec![
                "primary-admins".into(),
                "github:org-admins".into(),
                format!("{partner_scope}:sec-admins"),
                format!("{stale_google_scope}:stale-admins"),
            ],
            admin_emails: vec![
                "primary-owner@example.com".into(),
                "github:gh-admin@example.com".into(),
                format!("{partner_scope}:partner-admin@example.com"),
                format!("{stale_google_scope}:google-admin@example.com"),
            ],
            allowed_emails: vec![
                "primary-member@example.com".into(),
                "github:gh-member@example.com".into(),
                format!("{stale_google_scope}:google-member@example.com"),
            ],
            trusted_providers: vec![TrustedIdentityProvider {
                provider: "partner".into(),
                issuer_url: partner_iss.into(),
                client_id: Some("partner-cid".into()),
                audience: None,
                jwks_uri: None,
                enabled: true,
            }],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };

        // Namespace detector checks github:, configured scopes, AND generic <label>:<12hex>:
        assert!(is_reserved_secondary_namespace("github:123", &oidc));
        assert!(is_reserved_secondary_namespace("GitHub:org-admins", &oidc));
        assert!(is_reserved_secondary_namespace(
            &format!("{partner_scope}:sec-admins"),
            &oidc
        ));
        assert!(is_reserved_secondary_namespace(
            &format!("{stale_google_scope}:stale-admins"),
            &oidc
        ));
        assert!(is_reserved_secondary_namespace(
            "GOOGLE:ABCDEF012345:ops",
            &oidc
        ));
        assert!(!is_reserved_secondary_namespace("primary-admins", &oidc));
        assert!(!is_reserved_secondary_namespace("urn:example:admins", &oidc));
        assert!(!is_reserved_secondary_namespace("primary-owner@example.com", &oidc));

        // 1. Primary-issuer user with spoofed secondary-scoped group or role MUST NOT match admin_groups -> 403
        for (groups, roles) in [
            (vec!["github:org-admins".into()], vec![]),
            (vec![], vec!["github:org-admins".into()]),
            (vec![format!("{partner_scope}:sec-admins")], vec![]),
            (vec![format!("{stale_google_scope}:stale-admins")], vec![]),
            (vec![], vec![format!("{stale_google_scope}:stale-admins")]),
        ] {
            let jwt = sign_hs256_jwt(
                &JwtClaims {
                    sub: "normal-primary-user".into(),
                    iss: Some("https://auth.primary.local".into()),
                    aud: Some(json!("cid")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: None,
                    email_verified: None,
                    groups,
                    roles,
                },
                secret,
            );
            let err = verifier.verify_bearer(&jwt, &oidc).await.unwrap_err();
            assert_eq!(err.status, StatusCode::FORBIDDEN);
        }

        // 2. Primary-issuer user with spoofed secondary-scoped email MUST NOT match admin_emails or allowed_emails -> 403
        for spoofed_email in [
            "github:gh-admin@example.com",
            "GitHub:gh-admin@example.com",
            &format!("{partner_scope}:partner-admin@example.com"),
            &format!("{stale_google_scope}:google-admin@example.com"),
            "github:gh-member@example.com",
            &format!("{stale_google_scope}:google-member@example.com"),
        ] {
            let jwt = sign_hs256_jwt(
                &JwtClaims {
                    sub: "normal-primary-user".into(),
                    iss: Some("https://auth.primary.local".into()),
                    aud: Some(json!("cid")),
                    exp: Some(future_exp),
                    nbf: None,
                    email: Some(spoofed_email.to_string()),
                    email_verified: Some(true),
                    groups: vec![],
                    roles: vec![],
                },
                secret,
            );
            let err = verifier.verify_bearer(&jwt, &oidc).await.unwrap_err();
            assert_eq!(
                err.status,
                StatusCode::FORBIDDEN,
                "expected primary email '{spoofed_email}' to be rejected"
            );
        }

        // 3. Primary-issuer member with an extra spoofed secondary admin group stays non-admin (no privilege escalation)
        let member_with_spoofed_group = sign_hs256_jwt(
            &JwtClaims {
                sub: "normal-primary-member".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("cid")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("primary-member@example.com".into()),
                email_verified: Some(true),
                groups: vec![format!("{stale_google_scope}:stale-admins")],
                roles: vec!["github:org-admins".into()],
            },
            secret,
        );
        let member_ctx = verifier
            .verify_bearer(&member_with_spoofed_group, &oidc)
            .await
            .unwrap();
        assert!(
            !member_ctx.is_admin,
            "primary member carrying secondary-scoped group/role must NOT escalate to admin"
        );

        // 4. Primary-issuer sub shaped like a removed secondary provider (`google:<12hex>:alice`) is rejected -> 403
        let stale_sub_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: format!("{stale_google_scope}:alice"),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("cid")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("primary-owner@example.com".into()),
                email_verified: Some(true),
                groups: vec!["primary-admins".into()],
                roles: vec![],
            },
            secret,
        );
        assert_eq!(
            verifier
                .verify_bearer(&stale_sub_jwt, &oidc)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // 5. Legitimate primary admin group and email still work, and legitimate secondary scoped entries still work
        let legit_primary = sign_hs256_jwt(
            &JwtClaims {
                sub: "legit-admin".into(),
                iss: Some("https://auth.primary.local".into()),
                aud: Some(json!("cid")),
                exp: Some(future_exp),
                nbf: None,
                email: Some("primary-owner@example.com".into()),
                email_verified: Some(true),
                groups: vec!["primary-admins".into()],
                roles: vec![],
            },
            secret,
        );
        assert!(verifier.verify_bearer(&legit_primary, &oidc).await.unwrap().is_admin);

        let legit_secondary = authorize_identity(
            &oidc,
            &format!("{partner_scope}:sec-user"),
            &[format!("{partner_scope}:sec-user")],
            None,
            false,
            vec!["sec-admins".into()],
            false,
            Some(&partner_scope),
            Some(future_exp),
        )
        .unwrap();
        assert!(legit_secondary.is_admin);
    }
}
