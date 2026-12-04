use std::fs;
use std::io::Write;
use std::path::Path;

use metrodeck_infra_protocol::InfraConfig;
use anyhow::{Context, Result};

/// Load `InfraConfig` from a TOML file, or return `InfraConfig::default()` if the file does not exist.
pub fn load_config(path: &Path) -> Result<InfraConfig> {
    if !path.exists() {
        return Ok(InfraConfig::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let cfg: InfraConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML config at {}", path.display()))?;
    Ok(cfg)
}

/// Persist `InfraConfig` atomically as TOML (`write temp -> sync_all -> rename`).
pub fn save_config_atomic(path: &Path, config: &InfraConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create config directory {}", parent.display())
            })?;
        }
    }

    let serialized =
        toml::to_string_pretty(config).context("failed to serialize InfraConfig to TOML")?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    {
        let mut file = fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create temp config {}", tmp_path.display()))?;
        file.write_all(serialized.as_bytes())
            .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to fsync temp config {}", tmp_path.display()))?;
    }

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to atomically replace {} with {}",
            path.display(),
            tmp_path.display()
        )
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::{InfraAuthMode, InfraKind};

    #[test]
    fn saves_and_loads_config_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.toml");
        let mut cfg = InfraConfig::default();
        cfg.name = "homelab-alpha".into();
        cfg.kind = InfraKind::ControlPlane;
        cfg.auth.mode = InfraAuthMode::PairingToken;
        cfg.auth.pairing_token = Some("secret-123".into());

        save_config_atomic(&path, &cfg).unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded.name, "homelab-alpha");
        assert_eq!(loaded.kind, InfraKind::ControlPlane);
        assert_eq!(loaded.auth.mode, InfraAuthMode::PairingToken);
        assert_eq!(loaded.auth.pairing_token.as_deref(), Some("secret-123"));
    }
}
