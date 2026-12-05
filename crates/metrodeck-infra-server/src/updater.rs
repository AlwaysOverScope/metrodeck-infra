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
use std::path::PathBuf;
use std::time::Duration;

use metrodeck_infra_protocol::{InfraUpdatePolicy, UpdateRequest, UpdateResponse};
use base64::Engine;
use chrono::Utc;
use ring::digest::{Context, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

use crate::state::InfraAppState;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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

/// Validate that a URL uses HTTPS, has a host, and has no embedded credentials.
pub fn validate_https_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|e| format!("invalid URL '{}': {e}", raw.trim()))?;
    if url.scheme() != "https" {
        return Err(format!("URL '{}' must use https://", raw.trim()));
    }
    if url.host_str().is_none() {
        return Err(format!("URL '{}' missing host", raw.trim()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL must not contain embedded credentials".into());
    }
    Ok(url)
}

/// Validate caller-provided `release_url` against the configured `github_repo` or `manifest_url` origin.
pub fn validate_release_url(raw_url: &str, policy: &InfraUpdatePolicy) -> Result<reqwest::Url, String> {
    let url = validate_https_url(raw_url)?;
    if url
        .path_segments()
        .is_some_and(|mut segs| segs.any(|s| s == ".." || s == "."))
    {
        return Err("release_url must not contain path traversal segments".into());
    }

    // 1. Allow official GitHub Releases download path for the configured `policy.github_repo`.
    let repo = policy.github_repo.trim();
    if !repo.is_empty() && validate_github_repo(repo).is_ok() {
        if url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
            && url.port().is_none()
        {
            let expected_prefix = format!("/{repo}/releases/download/");
            if url.path().starts_with(&expected_prefix) && url.path().len() > expected_prefix.len() {
                return Ok(url);
            }
        }
    }

    // 2. Allow same HTTPS origin as configured `policy.manifest_url`.
    if let Some(manifest_raw) = policy
        .manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(manifest_url) = validate_https_url(manifest_raw) {
            if url.origin() == manifest_url.origin() {
                return Ok(url);
            }
        }
    }

    Err(format!(
        "release_url '{}' is not allowed (must be https://github.com/{}/releases/download/... or match configured HTTPS manifest_url origin)",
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
        _ => candidate.trim().trim_start_matches('v') != current.trim().trim_start_matches('v'),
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

async fn fetch_companion_sha256(
    client: &reqwest::Client,
    checksum_url: &str,
    asset_name: Option<&str>,
) -> Option<String> {
    if validate_https_url(checksum_url).is_err() {
        return None;
    }
    let resp = client.get(checksum_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    parse_sha256_checksum(&text, asset_name)
}

pub async fn check_latest_release(policy: &InfraUpdatePolicy) -> Result<Option<ResolvedRelease>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("ae-infra/{VERSION}"))
        .build()
        .map_err(|e| format!("http client init: {e}"))?;

    if let Some(manifest) = policy.manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_https_url(manifest)?;
        let resp = client
            .get(manifest)
            .send()
            .await
            .map_err(|e| format!("manifest fetch failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("manifest returned HTTP {}", resp.status().as_u16()));
        }
        let val: Value = resp.json().await.map_err(|e| format!("manifest JSON error: {e}"))?;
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
            validate_https_url(dl)?;
        }
        let mut sha256 = val
            .pointer(&format!("/platforms/{key}/sha256"))
            .or_else(|| val.get("sha256"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if sha256.is_none() {
            if let Some(ref dl) = download_url {
                sha256 = fetch_sha256_for_download_url(&client, dl).await;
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
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=10");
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
        validate_https_url(dl)?;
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(bytes);
    let digest = ctx.finish();
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

async fn download_and_swap_binary(
    binary_path: &PathBuf,
    download_url: &str,
    expected_sha256: Option<&str>,
    ed25519_public_key_hex: Option<&str>,
) -> Result<(), String> {
    validate_https_url(download_url)?;

    // Fail closed on missing or malformed SHA-256 digest.
    let expected_hex = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "refusing self-update without verified SHA-256 checksum (missing expected_sha256)".to_string()
        })
        .and_then(validate_sha256_hex)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .user_agent(format!("ae-infra/{VERSION}"))
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download returned HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("download body error: {e}"))?;
    if bytes.len() < 1024 {
        return Err("downloaded artifact looks unexpectedly small (< 1KB)".into());
    }

    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(&expected_hex) {
        return Err(format!(
            "SHA-256 checksum mismatch (expected {expected_hex}, got {actual})"
        ));
    }

    // Optional Ed25519 signature verification (fails closed when public key is configured).
    if let Some(pk_hex) = ed25519_public_key_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let sig_url = format!("{download_url}.sig");
        validate_https_url(&sig_url)?;
        let sig_resp = client
            .get(&sig_url)
            .send()
            .await
            .map_err(|e| format!("Ed25519 signature fetch failed ({sig_url}): {e}"))?;
        if !sig_resp.status().is_success() {
            return Err(format!(
                "Ed25519 signature endpoint returned HTTP {} ({sig_url})",
                sig_resp.status().as_u16()
            ));
        }
        let sig_bytes = sig_resp
            .bytes()
            .await
            .map_err(|e| format!("Ed25519 signature body error: {e}"))?;
        verify_ed25519_signature(pk_hex, &bytes, &sig_bytes)?;
    }

    // Stage binary with a unique filename inside binary_path.parent() with mode 0o755.
    let parent_dir = binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("cannot determine parent directory for {}", binary_path.display()))?;
    let base_name = binary_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("metrodeck-infra");
    let tmp_path = parent_dir.join(format!(".{base_name}.new.{}", uuid::Uuid::new_v4()));
    let bak_path = parent_dir.join(format!("{base_name}.bak"));

    let stage_res: Result<(), String> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create staging binary {}: {e}", tmp_path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write staging binary {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync staging binary {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod 0755 staging binary {}: {e}", tmp_path.display()))?;
        }
        Ok(())
    })();
    if let Err(err) = stage_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if binary_path.exists() {
        let _ = std::fs::remove_file(&bak_path);
        if let Err(e) = std::fs::rename(binary_path, &bak_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("backup existing binary: {e}"));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, binary_path) {
        let _ = std::fs::remove_file(&tmp_path);
        if bak_path.exists() {
            let _ = std::fs::rename(&bak_path, binary_path);
        }
        return Err(format!("atomic binary swap failed (rolled back): {e}"));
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
    let policy = state.config.read().await.update_policy.clone();
    let binary_path = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/metrodeck-infra"));
    let binary_path_str = binary_path.display().to_string();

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
            if let Ok(client) = reqwest::Client::builder()
                .timeout(Duration::from_secs(12))
                .user_agent(format!("ae-infra/{VERSION}"))
                .build()
            {
                sha256 = fetch_sha256_for_download_url(&client, raw_url).await;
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

    match download_and_swap_binary(
        &binary_path,
        &url,
        sha256.as_deref(),
        policy.ed25519_public_key_hex.as_deref(),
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
}
