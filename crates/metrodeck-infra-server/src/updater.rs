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
use std::path::PathBuf;
use std::time::Duration;

use metrodeck_infra_protocol::{InfraUpdatePolicy, UpdateRequest, UpdateResponse};
use chrono::Utc;
use ring::digest::{Context, SHA256};
use serde::Deserialize;
use serde_json::Value;

use crate::state::InfraAppState;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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

pub async fn check_latest_release(policy: &InfraUpdatePolicy) -> Result<Option<ResolvedRelease>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("ae-infra/{VERSION}"))
        .build()
        .map_err(|e| format!("http client init: {e}"))?;

    if let Some(manifest) = policy.manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        let sha256 = val
            .pointer(&format!("/platforms/{key}/sha256"))
            .or_else(|| val.get("sha256"))
            .and_then(|v| v.as_str())
            .map(String::from);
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

    Ok(picked.map(|rel| {
        let asset = rel
            .assets
            .iter()
            .find(|a| asset_matches_platform(&a.name));
        ResolvedRelease {
            version: rel.tag_name.trim_start_matches('v').to_string(),
            download_url: asset.map(|a| a.browser_download_url.clone()),
            sha256: None,
        }
    }))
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
) -> Result<(), String> {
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
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "SHA-256 checksum mismatch (expected {expected}, got {actual})"
            ));
        }
    }

    let tmp_path = binary_path.with_extension("new");
    let bak_path = binary_path.with_extension("bak");
    std::fs::write(&tmp_path, &bytes)
        .map_err(|e| format!("write staging binary {}: {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755));
    }

    if binary_path.exists() {
        let _ = std::fs::remove_file(&bak_path);
        std::fs::rename(binary_path, &bak_path)
            .map_err(|e| format!("backup existing binary: {e}"))?;
    }
    if let Err(e) = std::fs::rename(&tmp_path, binary_path) {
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
    let mut sha256 = req.sha256.clone();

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

    match download_and_swap_binary(&binary_path, &url, sha256.as_deref()).await {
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
