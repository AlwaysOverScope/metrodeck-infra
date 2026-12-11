//! Autonomous & Client-Pinged Self-Update Engine for `ae-infra`.
//!
//! Supports:
//! 1. **Autonomous background updates** (`update_policy.auto_update = true`) checking GitHub Releases
//!    or a self-hosted `releases.json` manifest on a configurable interval.
//! 2. **Client-pinged updates** (`POST /infra/v1/update`, guarded by `RequireAdmin`) triggered when
//!    Desktop or Android detects a newer version/protocol requirement on login.
//! 3. **Safe atomic swap + rollback**: downloads to `<exe>.new`, verifies optional SHA-256 via `ring`,
//!    backs up `<exe>` to `<exe>.bak`, swaps atomically, and schedules a graceful restart.

use std::cmp::Ordering;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use metrodeck_infra_drivers::{
    SsrfSafeDnsResolver, validate_and_resolve_https_url, validate_https_url_ssrf,
};
use metrodeck_infra_protocol::{InfraUpdatePolicy, UpdateRequest, UpdateResponse};
use base64::Engine;
use chrono::Utc;
use ring::digest::{Context, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

use crate::state::InfraAppState;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_BINARY_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

/// Validate `owner/repo` strictly against `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`.
pub fn validate_github_repo(repo: &str) -> Result<(), String> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(format!(
            "invalid github_repo '{trimmed}': expected 'owner/repo'"
        ));
    };
    if name.contains('/') {
        return Err(format!(
            "invalid github_repo '{trimmed}': must contain exactly one '/'"
        ));
    }
    for seg in [owner, name] {
        if seg.is_empty()
            || seg.len() > 100
            || seg == "."
            || seg == ".."
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid github_repo segment '{seg}'"));
        }
    }
    Ok(())
}

/// Validate that a URL uses HTTPS, has a host, has no embedded credentials,
/// and does not target loopback, private, link-local, metadata, unspecified, or mapped/NAT64 IPs.
pub fn validate_https_url(raw: &str) -> Result<reqwest::Url, String> {
    validate_https_url_ssrf(raw, false).map_err(|e| e.to_string())
}

const GITHUB_REDIRECT_ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "api.github.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum RedirectScope {
    GithubReleases { repo: String },
    ManifestOrigin(reqwest::Url),
}

fn manifest_parent_dir_prefix(manifest_url: &reqwest::Url) -> String {
    let path = manifest_url.path();
    match path.rfind('/') {
        Some(idx) => path[..=idx].to_string(),
        None => "/".to_string(),
    }
}

fn path_starts_with_ignore_ascii_case(path: &str, prefix: &str) -> bool {
    path.len() > prefix.len()
        && path
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn extract_github_release_manifest_repo(url: &reqwest::Url) -> Option<String> {
    if !url
        .host_str()
        .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case("github.com"))
        || !matches!(url.port(), None | Some(443))
    {
        return None;
    }
    if has_encoded_or_raw_traversal(url.as_str(), url) {
        return None;
    }
    let segs: Vec<&str> = url.path_segments()?.collect();
    if segs.len() < 5 {
        return None;
    }
    let repo = format!("{}/{}", segs[0], segs[1]);
    if validate_github_repo(&repo).is_err() || segs[2] != "releases" {
        return None;
    }
    let is_download = segs[3] == "download" && !segs[4].is_empty();
    let is_latest_download =
        segs[3] == "latest" && segs.get(4) == Some(&"download") && segs.get(5).is_some_and(|s| !s.is_empty());
    if is_download || is_latest_download {
        Some(repo)
    } else {
        None
    }
}

fn redirect_scope_for_manifest_url(manifest_url: &reqwest::Url) -> RedirectScope {
    if let Some(repo) = extract_github_release_manifest_repo(manifest_url) {
        RedirectScope::GithubReleases { repo }
    } else {
        RedirectScope::ManifestOrigin(manifest_url.clone())
    }
}

fn is_allowed_github_release_download_url(
    url: &reqwest::Url,
    policy: &InfraUpdatePolicy,
) -> bool {
    let repo = policy.github_repo.trim();
    if repo.is_empty() || validate_github_repo(repo).is_err() {
        return false;
    }
    if !url
        .host_str()
        .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case("github.com"))
        || !matches!(url.port(), None | Some(443))
    {
        return false;
    }
    let expected_prefix = format!("/{repo}/releases/download/");
    url.path().starts_with(&expected_prefix) && url.path().len() > expected_prefix.len()
}

fn url_matches_manifest_dir_scope(url: &reqwest::Url, manifest_url: &reqwest::Url) -> bool {
    if url.origin() != manifest_url.origin() {
        return false;
    }
    if has_encoded_or_raw_traversal(url.as_str(), url) {
        return false;
    }
    let prefix = manifest_parent_dir_prefix(manifest_url);
    url.path().starts_with(&prefix) && url.path().len() > prefix.len()
}

fn check_redirect_target(
    url: &reqwest::Url,
    hops: usize,
    scope: &RedirectScope,
) -> Result<(), String> {
    if hops >= MAX_REDIRECT_HOPS {
        return Err(format!("too many redirects (max {MAX_REDIRECT_HOPS})"));
    }
    // Syntactic HTTPS + SSRF check; SsrfSafeDnsResolver validates DNS right before dialing.
    validate_https_url_ssrf(url.as_str(), false)
        .map_err(|e| format!("redirect target rejected: {e}"))?;

    match scope {
        RedirectScope::GithubReleases { repo } => {
            validate_github_repo(repo)?;
            let host = url
                .host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .unwrap_or_default();
            let port_ok = matches!(url.port(), None | Some(443));
            if !port_ok || !GITHUB_REDIRECT_ALLOWED_HOSTS.contains(&host.as_str()) {
                return Err(format!(
                    "redirect target host '{host}' is not an allowed GitHub release host"
                ));
            }
            // INFRA-R5-L1: Pin github.com hops to /{repo}/releases/ and api.github.com hops to
            // /repos/{repo}/ while still permitting objects/release-assets.githubusercontent.com.
            if host == "github.com" {
                let expected_prefix = format!("/{repo}/releases/");
                if has_encoded_or_raw_traversal(url.as_str(), url)
                    || !path_starts_with_ignore_ascii_case(url.path(), &expected_prefix)
                {
                    return Err(format!(
                        "redirect target '{}' does not match configured GitHub releases prefix '{}'",
                        url.as_str(),
                        expected_prefix
                    ));
                }
            } else if host == "api.github.com" {
                let expected_prefix = format!("/repos/{repo}/");
                if has_encoded_or_raw_traversal(url.as_str(), url)
                    || !path_starts_with_ignore_ascii_case(url.path(), &expected_prefix)
                {
                    return Err(format!(
                        "redirect target '{}' does not match configured GitHub API repo prefix '{}'",
                        url.as_str(),
                        expected_prefix
                    ));
                }
            }
        }
        RedirectScope::ManifestOrigin(manifest_url) => {
            if !url_matches_manifest_dir_scope(url, manifest_url) {
                return Err(format!(
                    "redirect target '{}' does not match configured manifest_url origin and directory prefix '{}'",
                    url.as_str(),
                    manifest_parent_dir_prefix(manifest_url)
                ));
            }
        }
    }
    Ok(())
}

fn redirect_scope_for_download_url(
    raw_url: &str,
    policy: &InfraUpdatePolicy,
) -> Result<RedirectScope, String> {
    let url = validate_release_url(raw_url, policy)?;
    // INFRA-R4-M3 / INFRA-R5-L1: Classify github.com/{repo}/releases/download/... as
    // GithubReleases { repo } BEFORE checking ManifestOrigin so GitHub-hosted releases.json
    // redirects to objects.githubusercontent.com work while remaining pinned to {repo}.
    if is_allowed_github_release_download_url(&url, policy) {
        return Ok(RedirectScope::GithubReleases {
            repo: policy.github_repo.trim().to_string(),
        });
    }
    if let Some(manifest_raw) = policy
        .manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(manifest_url) = validate_https_url(manifest_raw) {
            if !has_encoded_or_raw_traversal(manifest_raw, &manifest_url)
                && url_matches_manifest_dir_scope(&url, &manifest_url)
            {
                if let Some(repo) = extract_github_release_manifest_repo(&url) {
                    return Ok(RedirectScope::GithubReleases { repo });
                }
                return Ok(RedirectScope::ManifestOrigin(manifest_url));
            }
        }
    }
    let repo = policy.github_repo.trim();
    validate_github_repo(repo)?;
    Ok(RedirectScope::GithubReleases {
        repo: repo.to_string(),
    })
}

fn build_updater_http_client(
    timeout: Duration,
    scope: RedirectScope,
) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if let Err(reason) = check_redirect_target(attempt.url(), attempt.previous().len(), &scope)
        {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(false)))
        .redirect(policy)
        .timeout(timeout)
        .user_agent(format!("ae-infra/{VERSION}"))
        .build()
        .map_err(|e| format!("http client init: {e}"))
}

fn has_encoded_or_raw_traversal(raw_url: &str, parsed: &reqwest::Url) -> bool {
    let lower_path = parsed.path().to_ascii_lowercase();
    let lower_raw = raw_url.to_ascii_lowercase();
    if lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains('\\')
        || lower_raw.contains("%2e%2e")
        || lower_raw.contains("%2f..")
        || lower_raw.contains("..%2f")
        || lower_raw.contains("%5c")
    {
        return true;
    }
    parsed
        .path_segments()
        .is_some_and(|mut segs| segs.any(|s| s == ".." || s == "."))
}

/// Validate caller-provided or manifest-provided `release_url` against the configured
/// `github_repo` or `manifest_url` parent directory prefix, rejecting query strings, fragments,
/// path traversal (raw or percent-encoded), and private/metadata/loopback IPs.
pub fn validate_release_url(raw_url: &str, policy: &InfraUpdatePolicy) -> Result<reqwest::Url, String> {
    let url = validate_https_url(raw_url)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("release_url must not contain query strings or fragments".into());
    }
    if has_encoded_or_raw_traversal(raw_url, &url) {
        return Err("release_url must not contain path traversal segments".into());
    }

    // 1. Allow official GitHub Releases download path for the configured `policy.github_repo`.
    if is_allowed_github_release_download_url(&url, policy) {
        return Ok(url);
    }

    // 2. Allow same HTTPS origin and parent directory prefix as configured `policy.manifest_url`.
    if let Some(manifest_raw) = policy
        .manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(manifest_url) = validate_https_url(manifest_raw) {
            if !has_encoded_or_raw_traversal(manifest_raw, &manifest_url)
                && url_matches_manifest_dir_scope(&url, &manifest_url)
            {
                return Ok(url);
            }
        }
    }

    Err(format!(
        "release_url '{}' is not allowed (must be https://github.com/{}/releases/download/... or under configured HTTPS manifest_url directory prefix)",
        raw_url.trim(),
        policy.github_repo.trim()
    ))
}

fn validate_sha256_hex(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 hex digest (expected 64 hex chars, got {})",
            clean.len()
        ));
    }
    Ok(clean)
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let clean = raw.trim();
    if clean.len() % 2 != 0 {
        return Err("hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "non-UTF8 hex".to_string())?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte '{s}'"))?;
        out.push(byte);
    }
    Ok(out)
}

/// Parse a `.sha256` or `SHA256SUMS.txt` file for the target asset filename.
pub fn parse_sha256_checksum(contents: &str, asset_name: Option<&str>) -> Option<String> {
    let mut single_line_candidate: Option<String> = None;
    let mut valid_lines = 0usize;

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Ok(valid_hash) = validate_sha256_hex(hash) else {
            continue;
        };
        valid_lines += 1;
        let file_part = parts
            .next()
            .map(|f| f.trim_start_matches('*').rsplit('/').next().unwrap_or(f));
        if let (Some(target), Some(entry_name)) = (asset_name, file_part) {
            if entry_name == target {
                return Some(valid_hash);
            }
        } else if file_part.is_none() {
            single_line_candidate = Some(valid_hash);
        } else if valid_lines == 1 && asset_name.is_none() {
            single_line_candidate = Some(valid_hash);
        }
    }

    if valid_lines == 1 {
        single_line_candidate
    } else {
        None
    }
}

/// Verify an Ed25519 signature (raw 64 bytes, 128-char hex, or base64) over `payload`.
pub fn verify_ed25519_signature(
    public_key_hex: &str,
    payload: &[u8],
    sig_bytes_raw: &[u8],
) -> Result<(), String> {
    let pk_bytes = decode_hex_bytes(public_key_hex)
        .map_err(|e| format!("invalid ed25519_public_key_hex: {e}"))?;
    if pk_bytes.len() != 32 {
        return Err(format!(
            "ed25519_public_key_hex must decode to 32 bytes, got {}",
            pk_bytes.len()
        ));
    }

    let sig: Vec<u8> = if sig_bytes_raw.len() == 64 {
        sig_bytes_raw.to_vec()
    } else {
        let text = std::str::from_utf8(sig_bytes_raw)
            .map_err(|_| "Ed25519 signature must be 64 raw bytes, hex, or base64".to_string())?
            .trim();
        if text.len() == 128 && text.chars().all(|c| c.is_ascii_hexdigit()) {
            decode_hex_bytes(text)?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text))
                .map_err(|_| "invalid Ed25519 signature encoding".to_string())?
        }
    };
    if sig.len() != 64 {
        return Err(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            sig.len()
        ));
    }

    let key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
    key.verify(payload, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let cleaned = raw.trim().trim_start_matches(['v', 'V']);
        let core_and_pre = cleaned.split('+').next()?.trim();
        let (core, pre) = match core_and_pre.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some((c, _)) => (c, None),
            None => (core_and_pre, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (SemVer::parse(candidate), SemVer::parse(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedRelease {
    pub version: String,
    pub download_url: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

fn asset_matches_platform(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.contains("metrodeck-infra") && !lower.contains("ae-infra") {
        return false;
    }
    let os_ok = match std::env::consts::OS {
        "linux" => lower.contains("linux"),
        "macos" => lower.contains("darwin") || lower.contains("macos") || lower.contains("apple"),
        "windows" => lower.contains("windows") || lower.contains("win64"),
        other => lower.contains(other),
    };
    let arch_ok = match std::env::consts::ARCH {
        "x86_64" => lower.contains("x86_64") || lower.contains("amd64"),
        "aarch64" => lower.contains("aarch64") || lower.contains("arm64"),
        other => lower.contains(other),
    };
    os_ok && arch_ok && !lower.ends_with(".sha256") && !lower.ends_with(".sig")
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!(
                "response size {len} exceeds maximum allowed {max_bytes} bytes"
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("response stream error: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response exceeded maximum allowed size of {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_companion_sha256(
    client: &reqwest::Client,
    checksum_url: &str,
    asset_name: Option<&str>,
) -> Option<String> {
    if validate_and_resolve_https_url(checksum_url, false)
        .await
        .is_err()
    {
        return None;
    }
    let resp = client.get(checksum_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_bounded_bytes(resp, MAX_CHECKSUM_BYTES).await.ok()?;
    let text = String::from_utf8(bytes).ok()?;
    parse_sha256_checksum(&text, asset_name)
}

pub async fn check_latest_release(policy: &InfraUpdatePolicy) -> Result<Option<ResolvedRelease>, String> {
    if let Some(manifest) = policy.manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let manifest_url = validate_and_resolve_https_url(manifest, false)
            .await
            .map_err(|e| e.to_string())?;
        // INFRA-R5-L1: GitHub-hosted releases.json (github.com/{repo}/releases/(download|latest/download)/...)
        // redirects via github.com/{repo}/releases/download/... and objects.githubusercontent.com;
        // select GithubReleases { repo } instead of ManifestOrigin so legitimate GitHub redirects work
        // while staying pinned to {repo}.
        let manifest_scope = redirect_scope_for_manifest_url(&manifest_url);
        let manifest_client = build_updater_http_client(Duration::from_secs(12), manifest_scope)?;
        let resp = manifest_client
            .get(manifest)
            .send()
            .await
            .map_err(|e| format!("manifest fetch failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("manifest returned HTTP {}", resp.status().as_u16()));
        }
        let body = read_bounded_bytes(resp, MAX_CHECKSUM_BYTES).await?;
        let val: Value =
            serde_json::from_slice(&body).map_err(|e| format!("manifest JSON error: {e}"))?;
        let version = val
            .get("version")
            .or_else(|| val.get("tag_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim_start_matches('v').to_string());
        let Some(version) = version else {
            return Ok(None);
        };
        let key = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let download_url = val
            .pointer(&format!("/platforms/{key}/url"))
            .or_else(|| val.get("url"))
            .and_then(|v| v.as_str())
            .map(String::from);
        if let Some(ref dl) = download_url {
            // Enforce same-origin / configured github_repo + SSRF + DNS check on manifest download_url.
            validate_release_url(dl, policy)?;
            validate_and_resolve_https_url(dl, false)
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut sha256 = val
            .pointer(&format!("/platforms/{key}/sha256"))
            .or_else(|| val.get("sha256"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if sha256.is_none() {
            if let Some(ref dl) = download_url {
                if let Ok(dl_scope) = redirect_scope_for_download_url(dl, policy) {
                    if let Ok(dl_client) = build_updater_http_client(Duration::from_secs(12), dl_scope) {
                        sha256 = fetch_sha256_for_download_url(&dl_client, dl).await;
                    }
                }
            }
        }
        return Ok(Some(ResolvedRelease {
            version,
            download_url,
            sha256,
        }));
    }

    let repo = policy.github_repo.trim();
    if repo.is_empty() {
        return Ok(None);
    }
    validate_github_repo(repo)?;
    let client = build_updater_http_client(
        Duration::from_secs(12),
        RedirectScope::GithubReleases {
            repo: repo.to_string(),
        },
    )?;
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=10");
    validate_and_resolve_https_url(&url, false)
        .await
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("GitHub releases request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "GitHub releases returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let releases: Vec<GithubRelease> = resp
        .json()
        .await
        .map_err(|e| format!("GitHub releases JSON error: {e}"))?;

    let allow_pre = policy.channel != "stable";
    let picked = releases
        .into_iter()
        .find(|r| !r.draft && (allow_pre || !r.prerelease));

    let Some(rel) = picked else {
        return Ok(None);
    };

    let asset = rel
        .assets
        .iter()
        .find(|a| asset_matches_platform(&a.name));
    let download_url = asset.map(|a| a.browser_download_url.clone());
    if let Some(ref dl) = download_url {
        validate_release_url(dl, policy)?;
    }

    let mut sha256 = None;
    if let Some(a) = asset {
        let companion_name = format!("{}.sha256", a.name);
        if let Some(cs_asset) = rel.assets.iter().find(|x| x.name == companion_name) {
            sha256 = fetch_companion_sha256(&client, &cs_asset.browser_download_url, Some(&a.name)).await;
        }
        if sha256.is_none() {
            if let Some(sums_asset) = rel
                .assets
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case("SHA256SUMS.txt") || x.name.eq_ignore_ascii_case("SHA256SUMS"))
            {
                sha256 = fetch_companion_sha256(&client, &sums_asset.browser_download_url, Some(&a.name)).await;
            }
        }
    }

    Ok(Some(ResolvedRelease {
        version: rel.tag_name.trim_start_matches('v').to_string(),
        download_url,
        sha256,
    }))
}

async fn fetch_sha256_for_download_url(client: &reqwest::Client, download_url: &str) -> Option<String> {
    let parsed = validate_https_url(download_url).ok()?;
    let asset_name = parsed
        .path_segments()
        .and_then(|s| s.last())
        .filter(|s| !s.is_empty())
        .map(String::from);

    let companion_url = format!("{download_url}.sha256");
    if let Some(sum) = fetch_companion_sha256(client, &companion_url, asset_name.as_deref()).await {
        return Some(sum);
    }

    if let Ok(sums_url) = parsed.join("SHA256SUMS.txt") {
        if let Some(sum) = fetch_companion_sha256(client, sums_url.as_str(), asset_name.as_deref()).await {
            return Some(sum);
        }
    }
    None
}

fn digest_to_hex(digest: ring::digest::Digest) -> String {
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn validate_current_exe_path(path: &Path) -> Result<(), String> {
    let lossy = path.to_string_lossy();
    if lossy.ends_with(" (deleted)") {
        return Err(
            "refusing self-update: current_exe() points to a deleted binary; restart service first"
                .into(),
        );
    }
    Ok(())
}

/// Atomically replace `binary_path` with `tmp_path` while preserving `<exe>.bak` via `fs::copy`
/// so `binary_path` is never absent on disk even for an instant.
fn atomic_swap_with_backup(binary_path: &Path, tmp_path: &Path) -> Result<(), String> {
    let parent_dir = binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("cannot determine parent directory for {}", binary_path.display()))?;
    let base_name = binary_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("metrodeck-infra");
    let bak_path = parent_dir.join(format!("{base_name}.bak"));

    if binary_path.exists() {
        let bak_tmp = parent_dir.join(format!(".{base_name}.bak.tmp.{}", uuid::Uuid::new_v4()));
        if let Err(e) = std::fs::copy(binary_path, &bak_tmp) {
            let _ = std::fs::remove_file(&bak_tmp);
            return Err(format!("backup existing binary: {e}"));
        }
        if let Err(e) = std::fs::rename(&bak_tmp, &bak_path) {
            let _ = std::fs::remove_file(&bak_tmp);
            return Err(format!("finalize backup binary: {e}"));
        }
    }

    // Single atomic rename over binary_path (zero missing-binary window).
    std::fs::rename(tmp_path, binary_path)
        .map_err(|e| format!("atomic binary swap failed (original binary preserved): {e}"))?;

    Ok(())
}

fn create_staging_binary_file(tmp_path: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(tmp_path)
        .map_err(|e| format!("create staging binary {}: {e}", tmp_path.display()))
}

fn mark_staging_binary_executable(tmp_path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod 0755 staging binary {}: {e}", tmp_path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = tmp_path;
    Ok(())
}

async fn download_and_swap_binary(
    binary_path: &Path,
    download_url: &str,
    expected_sha256: Option<&str>,
    ed25519_public_key_hex: Option<&str>,
    redirect_scope: RedirectScope,
) -> Result<(), String> {
    validate_current_exe_path(binary_path)?;
    validate_https_url(download_url)?;

    // Fail closed on missing or malformed SHA-256 digest before touching the network.
    let expected_hex = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "refusing self-update without verified SHA-256 checksum (missing expected_sha256)".to_string()
        })
        .and_then(validate_sha256_hex)?;

    validate_and_resolve_https_url(download_url, false)
        .await
        .map_err(|e| e.to_string())?;

    let client = build_updater_http_client(Duration::from_secs(90), redirect_scope)?;

    let mut resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download returned HTTP {}", resp.status().as_u16()));
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_BINARY_BYTES {
            return Err(format!(
                "download Content-Length {len} exceeds maximum allowed {MAX_BINARY_BYTES} bytes"
            ));
        }
    }

    // INFRA-R4-L2: Stage unverified binary with mode 0o600 (non-executable, owner-only).
    // Permissions are promoted to 0o755 ONLY after SHA-256 and Ed25519 verification succeed.
    let parent_dir = binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("cannot determine parent directory for {}", binary_path.display()))?;
    let base_name = binary_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("metrodeck-infra");
    let tmp_path = parent_dir.join(format!(".{base_name}.new.{}", uuid::Uuid::new_v4()));

    let mut file = create_staging_binary_file(&tmp_path)?;

    // Stream response chunks directly to tmp_path while computing SHA-256 with a strict 128 MiB cap.
    let mut hasher = Context::new(&SHA256);
    let mut total_bytes: usize = 0;
    let stream_res: Result<(), String> = async {
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("download body error: {e}"))?
        {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_BINARY_BYTES {
                return Err(format!(
                    "downloaded artifact exceeds maximum allowed size of {MAX_BINARY_BYTES} bytes"
                ));
            }
            hasher.update(&chunk);
            file.write_all(&chunk)
                .map_err(|e| format!("write staging binary {}: {e}", tmp_path.display()))?;
        }
        file.sync_all()
            .map_err(|e| format!("fsync staging binary {}: {e}", tmp_path.display()))?;
        Ok(())
    }
    .await;
    drop(file);

    if let Err(err) = stream_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if total_bytes < 1024 {
        let _ = std::fs::remove_file(&tmp_path);
        return Err("downloaded artifact looks unexpectedly small (< 1KB)".into());
    }

    let actual = digest_to_hex(hasher.finish());
    if !actual.eq_ignore_ascii_case(&expected_hex) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "SHA-256 checksum mismatch (expected {expected_hex}, got {actual})"
        ));
    }

    // Optional Ed25519 signature verification (fails closed when public key is configured).
    if let Some(pk_hex) = ed25519_public_key_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let sig_url = format!("{download_url}.sig");
        if let Err(err) = validate_and_resolve_https_url(&sig_url, false).await {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.to_string());
        }
        let sig_resp = match client.get(&sig_url).send().await {
            Ok(r) => r,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("Ed25519 signature fetch failed ({sig_url}): {e}"));
            }
        };
        if !sig_resp.status().is_success() {
            let status = sig_resp.status().as_u16();
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "Ed25519 signature endpoint returned HTTP {status} ({sig_url})"
            ));
        }
        let sig_bytes = match read_bounded_bytes(sig_resp, MAX_SIGNATURE_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("Ed25519 signature body error: {e}"));
            }
        };
        let payload = match std::fs::read(&tmp_path) {
            Ok(b) => b,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("read staging binary for Ed25519 verification: {e}"));
            }
        };
        if let Err(e) = verify_ed25519_signature(pk_hex, &payload, &sig_bytes) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if let Err(err) = mark_staging_binary_executable(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = atomic_swap_with_backup(binary_path, &tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn schedule_graceful_restart(binary_path: PathBuf) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        // Prefer systemd restart when managed by systemd
        if std::env::var_os("INVOCATION_ID").is_some() {
            let _ = std::process::Command::new("systemctl")
                .args(["restart", "ae-infra"])
                .spawn();
            std::process::exit(0);
        }
        // Otherwise spawn replacement process with the exact same CLI args and exit cleanly
        match std::process::Command::new(&binary_path).args(&args).spawn() {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                tracing::error!(error = %e, "Failed to respawn updated ae-infra binary");
            }
        }
    });
}

pub async fn execute_update(state: &InfraAppState, req: UpdateRequest) -> UpdateResponse {
    // Serialize concurrent self-update calls to prevent staging/backup races.
    let _update_guard = state.update_lock.lock().await;

    let policy = state.config.read().await.update_policy.clone();
    let binary_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return UpdateResponse {
                current_version: VERSION.to_string(),
                target_version: req.target_version,
                available_version: None,
                binary_path: String::new(),
                status: "failed".into(),
                updated: false,
                restart_scheduled: false,
                rollback_supported: true,
                message: format!("refusing self-update: failed to resolve current_exe(): {e}"),
                checked_at: Utc::now(),
            };
        }
    };
    let binary_path_str = binary_path.display().to_string();
    if let Err(err) = validate_current_exe_path(&binary_path) {
        return UpdateResponse {
            current_version: VERSION.to_string(),
            target_version: req.target_version,
            available_version: None,
            binary_path: binary_path_str,
            status: "failed".into(),
            updated: false,
            restart_scheduled: false,
            rollback_supported: true,
            message: err,
            checked_at: Utc::now(),
        };
    }

    if req.requested_by_client_version.is_some() && !policy.allow_client_ping_update {
        return UpdateResponse {
            current_version: VERSION.to_string(),
            target_version: req.target_version,
            available_version: None,
            binary_path: binary_path_str,
            status: "policy_disabled".into(),
            updated: false,
            restart_scheduled: false,
            rollback_supported: true,
            message: "Client-triggered updates are disabled in this Infra's update_policy".into(),
            checked_at: Utc::now(),
        };
    }

    let mut target_version = req.target_version.clone();
    let mut download_url = req.release_url.clone().filter(|s| !s.trim().is_empty());
    let mut sha256 = req.sha256.clone().filter(|s| !s.trim().is_empty());

    // Validate caller-supplied release_url against HTTPS and configured github_repo / manifest_url origin.
    if let Some(ref raw_url) = download_url {
        if let Err(err) = validate_release_url(raw_url, &policy) {
            return UpdateResponse {
                current_version: VERSION.to_string(),
                target_version,
                available_version: None,
                binary_path: binary_path_str,
                status: "rejected".into(),
                updated: false,
                restart_scheduled: false,
                rollback_supported: true,
                message: err,
                checked_at: Utc::now(),
            };
        }
        // If caller supplied an allowed release_url without an explicit sha256, try fetching companion checksum.
        if sha256.is_none() && !req.dry_run {
            if let Ok(scope) = redirect_scope_for_download_url(raw_url, &policy) {
                if let Ok(client) = build_updater_http_client(Duration::from_secs(12), scope) {
                    sha256 = fetch_sha256_for_download_url(&client, raw_url).await;
                }
            }
        }
    }

    if download_url.is_none() {
        match check_latest_release(&policy).await {
            Ok(Some(rel)) => {
                if target_version.is_none() {
                    target_version = Some(rel.version.clone());
                }
                if is_newer_version(&rel.version, VERSION) {
                    download_url = rel.download_url;
                    if sha256.is_none() {
                        sha256 = rel.sha256;
                    }
                } else {
                    return UpdateResponse {
                        current_version: VERSION.to_string(),
                        target_version: req.target_version.or(Some(rel.version.clone())),
                        available_version: Some(rel.version),
                        binary_path: binary_path_str,
                        status: "up_to_date".into(),
                        updated: false,
                        restart_scheduled: false,
                        rollback_supported: true,
                        message: format!("ae-infra {VERSION} is already up to date"),
                        checked_at: Utc::now(),
                    };
                }
            }
            Ok(None) => {
                if target_version.as_deref() == Some(VERSION) {
                    return UpdateResponse {
                        current_version: VERSION.to_string(),
                        target_version,
                        available_version: None,
                        binary_path: binary_path_str,
                        status: "up_to_date".into(),
                        updated: false,
                        restart_scheduled: false,
                        rollback_supported: true,
                        message: format!("ae-infra {VERSION} is already up to date"),
                        checked_at: Utc::now(),
                    };
                }
                return UpdateResponse {
                    current_version: VERSION.to_string(),
                    target_version,
                    available_version: None,
                    binary_path: binary_path_str,
                    status: "no_release_found".into(),
                    updated: false,
                    restart_scheduled: false,
                    rollback_supported: true,
                    message: format!(
                        "No published ae-infra release found in {} (current {VERSION}); use SSH binary push or provide release_url",
                        policy.github_repo
                    ),
                    checked_at: Utc::now(),
                };
            }
            Err(err) => {
                return UpdateResponse {
                    current_version: VERSION.to_string(),
                    target_version,
                    available_version: None,
                    binary_path: binary_path_str,
                    status: "check_failed".into(),
                    updated: false,
                    restart_scheduled: false,
                    rollback_supported: true,
                    message: format!("Update check failed: {err}"),
                    checked_at: Utc::now(),
                };
            }
        }
    }

    if let Some(ref tv) = target_version {
        if !is_newer_version(tv, VERSION) && req.release_url.is_none() {
            return UpdateResponse {
                current_version: VERSION.to_string(),
                target_version: Some(tv.clone()),
                available_version: Some(tv.clone()),
                binary_path: binary_path_str,
                status: "up_to_date".into(),
                updated: false,
                restart_scheduled: false,
                rollback_supported: true,
                message: format!("ae-infra {VERSION} is already up to date"),
                checked_at: Utc::now(),
            };
        }
    }

    if req.dry_run {
        return UpdateResponse {
            current_version: VERSION.to_string(),
            target_version: target_version.clone(),
            available_version: target_version.clone(),
            binary_path: binary_path_str,
            status: "update_available".into(),
            updated: false,
            restart_scheduled: false,
            rollback_supported: true,
            message: format!(
                "Update available ({} -> {}); run without dry_run to apply atomic binary swap",
                VERSION,
                target_version.as_deref().unwrap_or("latest")
            ),
            checked_at: Utc::now(),
        };
    }

    let Some(url) = download_url else {
        return UpdateResponse {
            current_version: VERSION.to_string(),
            target_version: target_version.clone(),
            available_version: target_version,
            binary_path: binary_path_str,
            status: "no_asset_for_platform".into(),
            updated: false,
            restart_scheduled: false,
            rollback_supported: true,
            message: format!(
                "Release found but no matching binary asset for {}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            checked_at: Utc::now(),
        };
    };

    let redirect_scope = match redirect_scope_for_download_url(&url, &policy) {
        Ok(s) => s,
        Err(err) => {
            return UpdateResponse {
                current_version: VERSION.to_string(),
                target_version,
                available_version: None,
                binary_path: binary_path_str,
                status: "rejected".into(),
                updated: false,
                restart_scheduled: false,
                rollback_supported: true,
                message: err,
                checked_at: Utc::now(),
            };
        }
    };

    match download_and_swap_binary(
        &binary_path,
        &url,
        sha256.as_deref(),
        policy.ed25519_public_key_hex.as_deref(),
        redirect_scope,
    )
    .await
    {
        Ok(()) => {
            if req.auto_restart {
                schedule_graceful_restart(binary_path);
            }
            UpdateResponse {
                current_version: VERSION.to_string(),
                target_version: target_version.clone(),
                available_version: target_version.clone(),
                binary_path: binary_path_str,
                status: if req.auto_restart {
                    "updating_restarting".into()
                } else {
                    "updated_restart_required".into()
                },
                updated: true,
                restart_scheduled: req.auto_restart,
                rollback_supported: true,
                message: format!(
                    "Atomically upgraded ae-infra ({VERSION} -> {}){}",
                    target_version.as_deref().unwrap_or("latest"),
                    if req.auto_restart {
                        " — restarting now"
                    } else {
                        " — restart to activate"
                    }
                ),
                checked_at: Utc::now(),
            }
        }
        Err(err) => UpdateResponse {
            current_version: VERSION.to_string(),
            target_version: target_version.clone(),
            available_version: target_version,
            binary_path: binary_path_str,
            status: "failed".into(),
            updated: false,
            restart_scheduled: false,
            rollback_supported: true,
            message: format!("Update failed (backup preserved): {err}"),
            checked_at: Utc::now(),
        },
    }
}

/// Autonomous background self-update loop (active whenever `update_policy.auto_update == true`).
pub fn spawn_auto_update_loop(state: InfraAppState) {
    tokio::spawn(async move {
        // Wait 2 minutes after boot before first check
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            let policy = state.config.read().await.update_policy.clone();
            let interval_mins = policy.check_interval_minutes.max(15);
            if policy.auto_update {
                let res = execute_update(
                    &state,
                    UpdateRequest {
                        target_version: None,
                        release_url: None,
                        sha256: None,
                        requested_by_client_version: None,
                        auto_restart: true,
                        dry_run: false,
                    },
                )
                .await;
                if res.updated {
                    tracing::info!(
                        from = %res.current_version,
                        to = ?res.target_version,
                        "Autonomous ae-infra self-update applied"
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(interval_mins * 60)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn validates_github_repo_and_release_urls() {
        assert!(validate_github_repo("AlwaysOverScope/metrodeck-infra").is_ok());
        assert!(validate_github_repo("owner/repo.name-1_2").is_ok());
        assert!(validate_github_repo("../evil/repo").is_err());
        assert!(validate_github_repo("owner/repo/extra").is_err());
        assert!(validate_github_repo("owner/repo?foo=bar").is_err());
        assert!(validate_github_repo("").is_err());

        let policy = InfraUpdatePolicy {
            github_repo: "AlwaysOverScope/metrodeck-infra".into(),
            manifest_url: Some("https://updates.example.com/releases.json".into()),
            ..Default::default()
        };

        // Allowed GitHub release asset
        assert!(
            validate_release_url(
                "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/metrodeck-infra-linux-x86_64",
                &policy
            )
            .is_ok()
        );
        // Allowed manifest_url HTTPS origin
        assert!(
            validate_release_url(
                "https://updates.example.com/bins/metrodeck-infra-linux-x86_64",
                &policy
            )
            .is_ok()
        );
        // Rejected: HTTP
        assert!(
            validate_release_url(
                "http://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin",
                &policy
            )
            .is_err()
        );
        // Rejected: different GitHub repo
        assert!(
            validate_release_url(
                "https://github.com/attacker/evil/releases/download/v1.0.0/bin",
                &policy
            )
            .is_err()
        );
        // Rejected: arbitrary host
        assert!(validate_release_url("https://evil.example.net/payload", &policy).is_err());
        // Rejected: percent-encoded path traversal (%2e%2e / %2f)
        assert!(
            validate_release_url(
                "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/%2e%2e/%2e%2e/attacker/evil/bin",
                &policy
            )
            .is_err()
        );
        assert!(
            validate_release_url(
                "https://updates.example.com/%2e%2e/secret",
                &policy
            )
            .is_err()
        );
        // Rejected: private / metadata IP targets and non-allowlisted hosts on redirect hops
        let gh_scope = RedirectScope::GithubReleases {
            repo: "AlwaysOverScope/metrodeck-infra".into(),
        };
        let manifest_scope = RedirectScope::ManifestOrigin(
            reqwest::Url::parse("https://updates.example.com/releases.json").unwrap(),
        );
        for bad_hop in [
            "http://github.com/file",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/bin",
            "https://10.0.0.1/bin",
            "https://[::ffff:169.254.169.254]/bin",
            "https://evil.example.net/payload",
            "https://github.com.evil.example/payload",
            "https://github.com:8443/payload",
        ] {
            let u = reqwest::Url::parse(bad_hop).unwrap();
            assert!(
                check_redirect_target(&u, 0, &gh_scope).is_err(),
                "expected GitHub scope to reject {bad_hop}"
            );
            assert!(
                check_redirect_target(&u, 0, &manifest_scope).is_err(),
                "expected manifest scope to reject {bad_hop}"
            );
        }
        // Allowed GitHub release redirect hosts
        for good_gh in [
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin",
            "https://objects.githubusercontent.com/github-production-release-asset/bin",
            "https://release-assets.githubusercontent.com/bin",
            "https://api.github.com/repos/AlwaysOverScope/metrodeck-infra/releases",
        ] {
            let u = reqwest::Url::parse(good_gh).unwrap();
            assert!(
                check_redirect_target(&u, 0, &gh_scope).is_ok(),
                "expected GitHub scope to allow {good_gh}"
            );
            // Custom manifest scope must NOT redirect to arbitrary GitHub hosts
            assert!(check_redirect_target(&u, 0, &manifest_scope).is_err());
        }
        // Custom manifest scope allows same origin only
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://updates.example.com/v2/bin").unwrap(),
                0,
                &manifest_scope
            )
            .is_ok()
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://other.example.com/v2/bin").unwrap(),
                0,
                &manifest_scope
            )
            .is_err()
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://github.com/bin").unwrap(),
                MAX_REDIRECT_HOPS,
                &gh_scope
            )
            .is_err()
        );
    }

    #[test]
    fn is_newer_version_fails_closed_on_non_semver() {
        assert!(is_newer_version("0.2.0", "0.1.0"));
        assert!(is_newer_version("v1.0.0", "0.9.9"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
        assert!(!is_newer_version("not-a-semver", "0.1.0"));
        assert!(!is_newer_version("latest", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "not-a-semver"));
    }

    #[test]
    fn rejects_deleted_current_exe_and_preserves_backup_on_atomic_swap() {
        assert!(validate_current_exe_path(Path::new("/usr/local/bin/metrodeck-infra")).is_ok());
        assert!(
            validate_current_exe_path(Path::new("/usr/local/bin/metrodeck-infra (deleted)"))
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("metrodeck-infra");
        let staged = dir.path().join(".metrodeck-infra.new.test");
        std::fs::write(&bin, b"old-binary-v1").unwrap();
        std::fs::write(&staged, b"new-binary-v2").unwrap();

        atomic_swap_with_backup(&bin, &staged).unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"new-binary-v2");
        assert_eq!(
            std::fs::read(dir.path().join("metrodeck-infra.bak")).unwrap(),
            b"old-binary-v1"
        );
        assert!(!staged.exists());
    }

    #[test]
    fn parses_sha256_sums_and_single_checksum() {
        let hash_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hash_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let sums = format!(
            "{hash_a}  metrodeck-infra-linux-x86_64\n{hash_b}  metrodeck-infra-linux-aarch64\n"
        );
        assert_eq!(
            parse_sha256_checksum(&sums, Some("metrodeck-infra-linux-aarch64")).as_deref(),
            Some(hash_b)
        );
        assert_eq!(
            parse_sha256_checksum(&format!("{hash_a}\n"), Some("metrodeck-infra-linux-x86_64"))
                .as_deref(),
            Some(hash_a)
        );
        assert!(parse_sha256_checksum(&sums, Some("missing-asset")).is_none());
    }

    #[tokio::test]
    async fn download_and_swap_fails_closed_without_sha256_or_https() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("metrodeck-infra");

        // Missing SHA-256 must fail closed before downloading
        let err = download_and_swap_binary(
            &bin,
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin",
            None,
            None,
            RedirectScope::GithubReleases {
                repo: "AlwaysOverScope/metrodeck-infra".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("SHA-256"));

        // Plain HTTP must fail closed
        let err = download_and_swap_binary(
            &bin,
            "http://example.com/bin",
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None,
            RedirectScope::GithubReleases {
                repo: "AlwaysOverScope/metrodeck-infra".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("https://"));
    }

    #[test]
    fn verifies_ed25519_signatures_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk_hex: String = kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let payload = b"metrodeck-infra release binary bytes";
        let sig = kp.sign(payload);
        assert!(verify_ed25519_signature(&pk_hex, payload, sig.as_ref()).is_ok());
        assert!(verify_ed25519_signature(&pk_hex, b"tampered", sig.as_ref()).is_err());
    }

    #[test]
    fn r4_m3_rejects_query_fragment_pins_manifest_dir_and_prioritizes_github_releases_scope() {
        let subdir_policy = InfraUpdatePolicy {
            github_repo: "AlwaysOverScope/metrodeck-infra".into(),
            manifest_url: Some("https://cdn.example.com/metrodeck/infra/releases.json".into()),
            ..Default::default()
        };

        // Query strings and fragments MUST be rejected in validate_release_url
        for bad in [
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin?foo=bar",
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin#frag",
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/bin?",
            "https://cdn.example.com/metrodeck/infra/v0.2.0/bin?token=1",
            "https://cdn.example.com/metrodeck/infra/v0.2.0/bin#x",
        ] {
            assert!(
                validate_release_url(bad, &subdir_policy).is_err(),
                "expected query/fragment URL to be rejected: {bad}"
            );
        }

        // Manifest parent directory prefix pinning in validate_release_url and ManifestOrigin redirects
        assert!(
            validate_release_url(
                "https://cdn.example.com/metrodeck/infra/v0.2.0/metrodeck-infra-linux-x86_64",
                &subdir_policy
            )
            .is_ok()
        );
        for outside in [
            "https://cdn.example.com/other-app/bin",
            "https://cdn.example.com/metrodeck/infra-evil/bin",
            "https://cdn.example.com/metrodeck/other/bin",
            "https://cdn.example.com/metrodeck/infra/",
        ] {
            assert!(
                validate_release_url(outside, &subdir_policy).is_err(),
                "expected out-of-prefix manifest release_url to be rejected: {outside}"
            );
        }

        let scope = RedirectScope::ManifestOrigin(
            reqwest::Url::parse("https://cdn.example.com/metrodeck/infra/releases.json").unwrap(),
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://cdn.example.com/metrodeck/infra/assets/bin").unwrap(),
                0,
                &scope
            )
            .is_ok()
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://cdn.example.com/other-tenant/bin").unwrap(),
                0,
                &scope
            )
            .is_err()
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse("https://cdn.example.com/metrodeck/infra-evil/bin").unwrap(),
                0,
                &scope
            )
            .is_err()
        );

        // GitHub-hosted manifest_url + GitHub release asset MUST classify as GithubReleases BEFORE ManifestOrigin
        let gh_manifest_policy = InfraUpdatePolicy {
            github_repo: "AlwaysOverScope/metrodeck-infra".into(),
            manifest_url: Some(
                "https://github.com/AlwaysOverScope/metrodeck-infra/releases/latest/download/releases.json"
                    .into(),
            ),
            ..Default::default()
        };
        let dl_scope = redirect_scope_for_download_url(
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.2.0/metrodeck-infra-linux-x86_64",
            &gh_manifest_policy,
        )
        .unwrap();
        assert_eq!(
            dl_scope,
            RedirectScope::GithubReleases {
                repo: "AlwaysOverScope/metrodeck-infra".into()
            }
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse(
                    "https://objects.githubusercontent.com/github-production-release-asset/123?X-Amz-Signature=abc"
                )
                .unwrap(),
                0,
                &dl_scope
            )
            .is_ok()
        );
    }

    #[test]
    fn r5_l1_pins_github_redirect_hops_to_repo_and_classifies_github_hosted_manifest_urls() {
        let gh_scope = RedirectScope::GithubReleases {
            repo: "AlwaysOverScope/metrodeck-infra".into(),
        };

        // Allowed hops pinned to configured repo + GitHub asset CDN hosts
        for good in [
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.3.0/releases.json",
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/latest/download/releases.json",
            "https://api.github.com/repos/AlwaysOverScope/metrodeck-infra/releases?per_page=10",
            "https://api.github.com/repos/AlwaysOverScope/metrodeck-infra/releases/assets/999",
            "https://objects.githubusercontent.com/github-production-release-asset/999?X-Amz-Signature=abc",
            "https://release-assets.githubusercontent.com/github-production-release-asset/999",
        ] {
            let u = reqwest::Url::parse(good).unwrap();
            assert!(
                check_redirect_target(&u, 0, &gh_scope).is_ok(),
                "expected GithubReleases scope to allow {good}"
            );
        }

        // Rejected hops: other repos, non-release paths on github.com, non-repo paths on api.github.com, traversal
        for bad in [
            "https://github.com/attacker/evil/releases/download/v1.0.0/bin",
            "https://github.com/AlwaysOverScope/metrodeck-infra-evil/releases/download/v1.0.0/bin",
            "https://github.com/AlwaysOverScope/metrodeck-infra/raw/main/releases.json",
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/",
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/%2e%2e/%2e%2e/attacker/evil/releases/download/v1/bin",
            "https://api.github.com/repos/attacker/evil/releases",
            "https://api.github.com/repos/AlwaysOverScope/metrodeck-infra-evil/releases",
            "https://api.github.com/user",
            "https://api.github.com/repos/AlwaysOverScope/metrodeck-infra/",
        ] {
            let u = reqwest::Url::parse(bad).unwrap();
            assert!(
                check_redirect_target(&u, 0, &gh_scope).is_err(),
                "expected GithubReleases scope to reject {bad}"
            );
        }

        // Manifest scope classification for GitHub-hosted releases.json (both latest/download and download/<tag>)
        let latest_manifest = reqwest::Url::parse(
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/latest/download/releases.json",
        )
        .unwrap();
        let latest_scope = redirect_scope_for_manifest_url(&latest_manifest);
        assert_eq!(latest_scope, gh_scope);
        // Legitimate GitHub latest -> tag -> objects CDN redirect chain succeeds
        assert!(
            check_redirect_target(
                &reqwest::Url::parse(
                    "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.3.0/releases.json"
                )
                .unwrap(),
                0,
                &latest_scope
            )
            .is_ok()
        );
        assert!(
            check_redirect_target(
                &reqwest::Url::parse(
                    "https://objects.githubusercontent.com/github-production-release-asset/12345"
                )
                .unwrap(),
                1,
                &latest_scope
            )
            .is_ok()
        );
        // Cross-repo redirect from GitHub manifest is rejected
        assert!(
            check_redirect_target(
                &reqwest::Url::parse(
                    "https://github.com/attacker/evil/releases/download/v0.3.0/releases.json"
                )
                .unwrap(),
                0,
                &latest_scope
            )
            .is_err()
        );

        let tagged_manifest = reqwest::Url::parse(
            "https://github.com/AlwaysOverScope/metrodeck-infra/releases/download/v0.3.0/releases.json",
        )
        .unwrap();
        assert_eq!(redirect_scope_for_manifest_url(&tagged_manifest), gh_scope);

        // Non-GitHub manifest URLs and non-release GitHub URLs stay pinned to ManifestOrigin
        let custom_manifest =
            reqwest::Url::parse("https://updates.example.com/infra/releases.json").unwrap();
        assert_eq!(
            redirect_scope_for_manifest_url(&custom_manifest),
            RedirectScope::ManifestOrigin(custom_manifest)
        );
        let raw_gh_manifest = reqwest::Url::parse(
            "https://github.com/AlwaysOverScope/metrodeck-infra/raw/main/releases.json",
        )
        .unwrap();
        assert_eq!(
            redirect_scope_for_manifest_url(&raw_gh_manifest),
            RedirectScope::ManifestOrigin(raw_gh_manifest)
        );
    }

    #[cfg(unix)]
    #[test]
    fn r4_l2_staging_binary_created_0600_and_chmod_0755_only_when_promoted() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join(".metrodeck-infra.new.test");
        let _file = create_staging_binary_file(&staged).unwrap();
        let initial_mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(initial_mode, 0o600);

        mark_staging_binary_executable(&staged).unwrap();
        let final_mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(final_mode, 0o755);
    }
}
