use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use metrodeck_infra_protocol::{InfraAuthConfig, InfraAuthMode, InfraOidcConfig, TenantContext};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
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
use tokio::sync::RwLock;

use crate::state::InfraAppState;

const CLOCK_SKEW_SECS: i64 = 30;
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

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
    pub email: Option<String>,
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
    sub: String,
    email: Option<String>,
    login: Option<String>,
}

const OAUTH_CACHE_TTL: Duration = Duration::from_secs(300);

/// Verifier supporting multi-provider OIDC Discovery + JWKS (RS256), HMAC-SHA256 (HS256),
/// and GitHub OAuth REST verification with RBAC (Admins vs Sandboxed Members).
pub struct OidcVerifier {
    http: reqwest::Client,
    jwks_cache: RwLock<HashMap<String, CachedJwks>>,
    oauth_cache: RwLock<HashMap<String, CachedOAuthIdentity>>,
}

impl OidcVerifier {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            jwks_cache: RwLock::new(HashMap::new()),
            oauth_cache: RwLock::new(HashMap::new()),
        }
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
            let resp = self
                .http
                .get(&discovery_url)
                .send()
                .await
                .map_err(|e| AuthError::unauthorized(format!("OIDC discovery failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AuthError::unauthorized(format!(
                    "OIDC discovery returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let doc: OidcDiscoveryDoc = resp.json().await.map_err(|e| {
                AuthError::unauthorized(format!("invalid OIDC discovery document: {e}"))
            })?;
            doc.jwks_uri
        };

        let resp = self
            .http
            .get(&jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::unauthorized(format!("JWKS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AuthError::unauthorized(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let jwks: JwksDocument = resp
            .json()
            .await
            .map_err(|e| AuthError::unauthorized(format!("invalid JWKS JSON: {e}")))?;

        let mut cache = self.jwks_cache.write().await;
        cache.insert(
            cache_key,
            CachedJwks {
                fetched_at: Instant::now(),
                keys: jwks.keys.clone(),
            },
        );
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
        if token.split('.').count() == 3 {
            return self.verify_jwt(token, oidc).await;
        }
        let github_enabled = oidc.allow_github_oauth
            || oidc
                .trusted_providers
                .iter()
                .any(|p| p.enabled && p.provider.eq_ignore_ascii_case("github"));
        if github_enabled {
            return self.verify_github_oauth(token, oidc).await;
        }
        Err(AuthError::unauthorized(
            "malformed JWT (and GitHub OAuth is not enabled on this Infra)",
        ))
    }

    async fn verify_github_oauth(
        &self,
        token: &str,
        oidc: &InfraOidcConfig,
    ) -> Result<TenantContext, AuthError> {
        let token_hash = hash_token_hex(token);
        let cached = {
            let cache = self.oauth_cache.read().await;
            cache
                .get(&token_hash)
                .filter(|c| c.fetched_at.elapsed() < OAUTH_CACHE_TTL)
                .cloned()
        };

        let ident = if let Some(c) = cached {
            c
        } else {
            let resp = self
                .http
                .get("https://api.github.com/user")
                .header(header::USER_AGENT, "ae-infra-oidc")
                .header(header::ACCEPT, "application/vnd.github+json")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| AuthError::unauthorized(format!("GitHub OAuth check failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AuthError::unauthorized(format!(
                    "GitHub rejected OAuth token (HTTP {})",
                    resp.status().as_u16()
                )));
            }
            let user_val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| AuthError::unauthorized(format!("Invalid GitHub user JSON: {e}")))?;
            let id_num = user_val
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| AuthError::unauthorized("GitHub user response missing id"))?;
            let login = user_val
                .get("login")
                .and_then(|v| v.as_str())
                .map(String::from);
            let mut email = user_val
                .get("email")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            // Fallback to /user/emails when user keeps their primary GitHub email private
            if email.is_none() {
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
                            email = arr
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
                                .map(String::from);
                        }
                    }
                }
            }

            let created = CachedOAuthIdentity {
                fetched_at: Instant::now(),
                sub: format!("github:{id_num}"),
                email,
                login,
            };
            let mut cache = self.oauth_cache.write().await;
            cache.insert(token_hash, created.clone());
            created
        };

        let mut extra_subjects = vec![ident.sub.clone()];
        if let Some(ref login) = ident.login {
            extra_subjects.push(format!("github:{login}"));
        }
        authorize_identity(oidc, &ident.sub, &extra_subjects, ident.email, Vec::new())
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
        let (matched_issuer, matched_audience, matched_jwks_uri) =
            select_trusted_issuer(oidc, unverified_claims.iss.as_deref())?;

        match header.alg.as_str() {
            "HS256" => {
                let secret = resolve_hs256_secret(oidc).ok_or_else(|| {
                    AuthError::unauthorized("HS256 JWT received but no HS256 secret is configured")
                })?;
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                hmac::verify(&key, signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| AuthError::unauthorized("invalid HS256 JWT signature"))?;
            }
            "RS256" => {
                let keys = self
                    .fetch_jwks_for(&matched_issuer, matched_jwks_uri.as_deref())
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
        if let Some(exp) = claims.exp {
            if now > exp + CLOCK_SKEW_SECS {
                return Err(AuthError::unauthorized("JWT has expired"));
            }
        }

        if !matched_issuer.trim().is_empty() {
            let expected = matched_issuer.trim_end_matches('/');
            let actual = claims.iss.as_deref().unwrap_or("").trim_end_matches('/');
            if actual != expected {
                return Err(AuthError::unauthorized("JWT issuer mismatch"));
            }
        }

        if let Some(expected_aud) = matched_audience
            .as_deref()
            .filter(|a| !a.trim().is_empty())
        {
            let matches_aud = match &claims.aud {
                Some(serde_json::Value::String(s)) => s == expected_aud,
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .any(|v| v.as_str() == Some(expected_aud)),
                _ => false,
            };
            if !matches_aud {
                return Err(AuthError::unauthorized("JWT audience mismatch"));
            }
        }

        let mut groups = claims.groups;
        for r in claims.roles {
            if !groups.contains(&r) {
                groups.push(r);
            }
        }

        let subs = vec![claims.sub.clone()];
        authorize_identity(oidc, &claims.sub, &subs, claims.email, groups)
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

fn select_trusted_issuer(
    oidc: &InfraOidcConfig,
    token_iss: Option<&str>,
) -> Result<(String, Option<String>, Option<String>), AuthError> {
    let actual = token_iss.unwrap_or("").trim_end_matches('/');
    let primary = oidc.issuer_url.trim().trim_end_matches('/');
    if primary.is_empty() || actual == primary {
        return Ok((
            oidc.issuer_url.clone(),
            oidc.audience.clone(),
            oidc.jwks_uri.clone(),
        ));
    }
    for tp in &oidc.trusted_providers {
        if !tp.enabled {
            continue;
        }
        let tp_iss = tp.issuer_url.trim().trim_end_matches('/');
        if !tp_iss.is_empty() && actual == tp_iss {
            return Ok((
                tp.issuer_url.clone(),
                tp.audience.clone().or_else(|| oidc.audience.clone()),
                tp.jwks_uri.clone(),
            ));
        }
    }
    Err(AuthError::unauthorized(format!(
        "JWT issuer '{actual}' is not in this Infra's trusted providers"
    )))
}

fn authorize_identity(
    oidc: &InfraOidcConfig,
    primary_sub: &str,
    all_subs: &[String],
    email: Option<String>,
    groups: Vec<String>,
) -> Result<TenantContext, AuthError> {
    let has_explicit_admins = !oidc.admin_subjects.is_empty()
        || !oidc.admin_emails.is_empty()
        || !oidc.admin_groups.is_empty();
    let has_user_allowlist = !oidc.admin_subjects.is_empty()
        || !oidc.admin_emails.is_empty()
        || !oidc.allowed_subjects.is_empty()
        || !oidc.allowed_emails.is_empty();
    let has_member_allowlist =
        !oidc.allowed_subjects.is_empty() || !oidc.allowed_emails.is_empty();

    let admin_sub_match = oidc
        .admin_subjects
        .iter()
        .any(|s| all_subs.iter().any(|cand| cand == s));
    let admin_email_match = email.as_deref().is_some_and(|em| {
        oidc.admin_emails
            .iter()
            .any(|ae| ae.eq_ignore_ascii_case(em))
    });
    let admin_group_match = groups
        .iter()
        .any(|g| oidc.admin_groups.iter().any(|ag| ag == g));
    let is_explicit_admin = admin_sub_match || admin_email_match || admin_group_match;

    let member_sub_match = oidc
        .allowed_subjects
        .iter()
        .any(|s| all_subs.iter().any(|cand| cand == s));
    let member_email_match = email.as_deref().is_some_and(|em| {
        oidc.allowed_emails
            .iter()
            .any(|ae| ae.eq_ignore_ascii_case(em))
    });
    let is_member_match = member_sub_match || member_email_match;

    if has_user_allowlist && !is_explicit_admin && !is_member_match {
        return Err(AuthError::forbidden(
            "OIDC/OAuth account is not authorized on this Infra",
        ));
    }

    // Strict RBAC when explicit admins are configured; backward-compatible single-owner admin when only allowed_* is set.
    let is_admin = if has_explicit_admins {
        is_explicit_admin
    } else if has_member_allowlist {
        is_member_match
    } else {
        false
    };

    Ok(TenantContext {
        tenant_id: primary_sub.to_string(),
        is_admin,
        auth_mode: InfraAuthMode::Oidc,
        subject: Some(primary_sub.to_string()),
        email,
        groups,
    })
}

impl Default for OidcVerifier {
    fn default() -> Self {
        Self::new()
    }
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
    let auth_cfg = state.config.read().await.auth.clone();

    match auth_cfg.mode {
        InfraAuthMode::Disabled => Ok(TenantContext {
            tenant_id: "shared".to_string(),
            is_admin: true,
            auth_mode: InfraAuthMode::Disabled,
            subject: None,
            email: None,
            groups: vec!["admins".to_string()],
        }),
        InfraAuthMode::PairingToken => {
            let expected = resolve_pairing_token(&auth_cfg).ok_or_else(|| {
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
            })
        }
        InfraAuthMode::Oidc => {
            let oidc = auth_cfg.oidc.as_ref().ok_or_else(|| {
                AuthError::unauthorized("oidc auth enabled but auth.oidc config is missing")
            })?;
            let token = extract_bearer_token(parts)
                .ok_or_else(|| AuthError::unauthorized("missing Authorization: Bearer token"))?;
            state.oidc_verifier.verify_bearer(token, oidc).await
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

    #[tokio::test]
    async fn rbac_separates_explicit_admins_from_sandboxed_members_and_supports_multi_issuer() {
        let secret = "test-shared-hs256-secret";
        let oidc = InfraOidcConfig {
            issuer_url: "https://accounts.google.com".into(),
            client_id: "auto-entity-client".into(),
            admin_emails: vec!["owner@example.com".into()],
            admin_subjects: vec!["sub-owner".into()],
            allowed_emails: vec!["friend@example.com".into()],
            allowed_subjects: vec!["sub-friend".into()],
            trusted_providers: vec![TrustedIdentityProvider {
                provider: "gitlab".into(),
                issuer_url: "https://gitlab.com".into(),
                client_id: Some("gl-client".into()),
                audience: None,
                jwks_uri: None,
                enabled: true,
            }],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        };
        let verifier = OidcVerifier::new();
        let future_exp = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64)
            + 3600;

        // 1. Owner via Google -> Admin
        let owner_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-owner".into(),
                iss: Some("https://accounts.google.com".into()),
                aud: None,
                exp: Some(future_exp),
                email: Some("owner@example.com".into()),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let owner_ctx = verifier.verify_bearer(&owner_jwt, &oidc).await.unwrap();
        assert!(owner_ctx.is_admin);
        assert_eq!(owner_ctx.tenant_id, "sub-owner");

        // 2. Friend via GitLab (trusted secondary issuer) -> Sandboxed non-admin Member
        let friend_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-friend".into(),
                iss: Some("https://gitlab.com".into()),
                aud: None,
                exp: Some(future_exp),
                email: Some("friend@example.com".into()),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let friend_ctx = verifier.verify_bearer(&friend_jwt, &oidc).await.unwrap();
        assert!(!friend_ctx.is_admin);
        assert_eq!(friend_ctx.tenant_id, "sub-friend");

        // 3. Stranger from Google -> 403 Forbidden
        let stranger_jwt = sign_hs256_jwt(
            &JwtClaims {
                sub: "sub-stranger".into(),
                iss: Some("https://accounts.google.com".into()),
                aud: None,
                exp: Some(future_exp),
                email: Some("stranger@example.com".into()),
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
                aud: None,
                exp: Some(future_exp),
                email: Some("owner@example.com".into()),
                groups: vec![],
                roles: vec![],
            },
            secret,
        );
        let err = verifier.verify_bearer(&rogue_jwt, &oidc).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }
}
