use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, SshPoolDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tokio::process::Command;

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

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
        if let Some(explicit) = req.config.get("ssh_target").and_then(|v| v.as_str()) {
            return Ok(explicit.to_string());
        }
        if self.config.targets.is_empty() {
            return Err(DriverError::Config(
                "ssh_pool driver requires at least one target in provisioner.ssh_pool.targets"
                    .into(),
            ));
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.config.targets.len();
        Ok(self.config.targets[idx].clone())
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
        let unit = self
            .config
            .systemd_unit
            .as_deref()
            .unwrap_or("lockai.service");
        let out = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                target,
                &format!("sudo systemctl start {unit}"),
            ])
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
        let unit = self
            .config
            .systemd_unit
            .as_deref()
            .unwrap_or("lockai.service");
        let out = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                target,
                &format!("sudo systemctl stop {unit}"),
            ])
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
