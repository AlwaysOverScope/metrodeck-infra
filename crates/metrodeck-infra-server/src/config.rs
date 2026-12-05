use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;

use metrodeck_infra_protocol::InfraConfig;
use anyhow::{Context, Result};

/// Returns true iff `bind` parses as a loopback socket address (`127.0.0.0/8`, `::1`, or `localhost:<port>`).
pub fn is_loopback_bind(bind: &str) -> bool {
    let trimmed = bind.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok() {
            return true;
        }
    }
    false
}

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

/// Persist `InfraConfig` atomically as TOML (`write temp (0600) -> sync_all -> rename`).
pub fn save_config_atomic(path: &Path, config: &InfraConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent).with_context(|| {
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

    let write_res: Result<()> = (|| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp config {}", tmp_path.display()))?;
        file.write_all(serialized.as_bytes())
            .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to fsync temp config {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod 0600 {}", tmp_path.display()))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically replace {} with {}",
                path.display(),
                tmp_path.display()
            )
        });
    }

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

    #[cfg(unix)]
    #[test]
    fn config_file_created_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let nested_dir = dir.path().join("private-cfg");
        let path = nested_dir.join("config.toml");
        let mut cfg = InfraConfig::default();
        cfg.auth.mode = InfraAuthMode::PairingToken;
        cfg.auth.pairing_token = Some("top-secret".into());

        save_config_atomic(&path, &cfg).unwrap();

        let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    #[test]
    fn detects_loopback_bind_addresses() {
        assert!(is_loopback_bind("127.0.0.1:8430"));
        assert!(is_loopback_bind("[::1]:8430"));
        assert!(is_loopback_bind("localhost:8430"));
        assert!(!is_loopback_bind("0.0.0.0:8430"));
        assert!(!is_loopback_bind("[::]:8430"));
        assert!(!is_loopback_bind("192.168.1.10:8430"));
    }
}
