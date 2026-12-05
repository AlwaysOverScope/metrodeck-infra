use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, SshPoolDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tokio::process::Command;

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name,
    validate_ssh_target, validate_systemd_unit,
};

/// SSH fleet compute driver dispatching lifecycle commands across a configured SSH host pool.
pub struct SshPoolDriver {
    config: SshPoolDriverConfig,
    cursor: AtomicUsize,
}

impl SshPoolDriver {
    pub fn new(config: SshPoolDriverConfig) -> Self {
        Self {
            config,
            cursor: AtomicUsize::new(0),
        }
    }

    fn pick_target(&self, req: &ProvisionRequest) -> DriverResult<String> {
        if self.config.targets.is_empty() {
            return Err(DriverError::Config(
                "ssh_pool driver requires at least one target in provisioner.ssh_pool.targets"
                    .into(),
            ));
        }
        let chosen = if let Some(explicit) = req.config.get("ssh_target").and_then(|v| v.as_str()) {
            let trimmed = explicit.trim();
            if !self.config.targets.iter().any(|t| t.trim() == trimmed) {
                return Err(DriverError::Config(format!(
                    "ssh_target '{trimmed}' is not in configured provisioner.ssh_pool.targets"
                )));
            }
            trimmed.to_string()
        } else {
            let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.config.targets.len();
            self.config.targets[idx].trim().to_string()
        };
        validate_ssh_target(&chosen)?;
        Ok(chosen)
    }

    fn build_ssh_args<'a>(target: &'a str, action: &'a str, unit: &'a str) -> DriverResult<Vec<&'a str>> {
        validate_ssh_target(target)?;
        validate_systemd_unit(unit)?;
        match action {
            "start" | "stop" => {}
            other => {
                return Err(DriverError::Config(format!(
                    "unsupported ssh systemctl action '{other}'"
                )));
            }
        }
        Ok(vec![
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "--",
            target,
            "sudo",
            "systemctl",
            action,
            unit,
        ])
    }
}

#[async_trait]
impl ComputeDriver for SshPoolDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::SshPool
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let target = self.pick_target(req)?;
        let pool = tenant_pool_name("ae-tenant", &req.tenant_id);
        let mut metadata = BTreeMap::new();
        metadata.insert("ssh_target".into(), json!(target));
        metadata.insert("pool".into(), json!(pool));
        if let Some(unit) = &self.config.systemd_unit {
            validate_systemd_unit(unit)?;
            metadata.insert("systemd_unit".into(), json!(unit));
        }

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::SshPool,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Running,
            endpoint: Some(format!("ssh://{target}")),
            resource_pool: Some(pool),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let target = env
            .metadata
            .get("ssh_target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.ssh_target".into()))?;
        if !self.config.targets.iter().any(|t| t.trim() == target) {
            return Err(DriverError::Config(format!(
                "ssh_target '{target}' is not in configured ssh_pool targets"
            )));
        }
        let unit = self
            .config
            .systemd_unit
            .as_deref()
            .unwrap_or("lockai.service");
        let ssh_args = Self::build_ssh_args(target, "start", unit)?;
        let out = Command::new("ssh")
            .args(&ssh_args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("ssh start {target}: {e}")))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let target = env
            .metadata
            .get("ssh_target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.ssh_target".into()))?;
        if !self.config.targets.iter().any(|t| t.trim() == target) {
            return Err(DriverError::Config(format!(
                "ssh_target '{target}' is not in configured ssh_pool targets"
            )));
        }
        let unit = self
            .config
            .systemd_unit
            .as_deref()
            .unwrap_or("lockai.service");
        let ssh_args = Self::build_ssh_args(target, "stop", unit)?;
        let out = Command::new("ssh")
            .args(&ssh_args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("ssh stop {target}: {e}")))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, _env: &ComputeEnvironment) -> DriverResult<()> {
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        Ok(env.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    #[test]
    fn rejects_arbitrary_ssh_target_and_injection() {
        let drv = SshPoolDriver::new(SshPoolDriverConfig {
            targets: vec!["operator@10.20.0.50".into()],
            systemd_unit: Some("lockai.service".into()),
        });

        let rogue = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "box".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({ "ssh_target": "-oProxyCommand=sh -c id" }),
            is_admin: false,
        };
        assert!(drv.pick_target(&rogue).is_err());

        let allowed = ProvisionRequest {
            config: json!({ "ssh_target": "operator@10.20.0.50" }),
            ..rogue
        };
        assert_eq!(drv.pick_target(&allowed).unwrap(), "operator@10.20.0.50");

        let args = SshPoolDriver::build_ssh_args("operator@10.20.0.50", "start", "lockai.service")
            .unwrap();
        assert_eq!(
            args,
            vec![
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "--",
                "operator@10.20.0.50",
                "sudo",
                "systemctl",
                "start",
                "lockai.service",
            ]
        );

        assert!(
            SshPoolDriver::build_ssh_args("operator@10.20.0.50", "start", "foo.service; id")
                .is_err()
        );
        assert!(SshPoolDriver::build_ssh_args("-oBad", "start", "lockai.service").is_err());
    }
}
