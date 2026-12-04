use std::collections::BTreeMap;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DockerDriverConfig, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

/// Docker / Podman driver provisioning isolated containers on per-tenant networks (`ae-tenant-<id>`).
pub struct DockerDriver {
    config: DockerDriverConfig,
}

impl DockerDriver {
    pub fn new(config: DockerDriverConfig) -> Self {
        Self { config }
    }

    fn container_name(env_id: &str) -> String {
        format!("ae-env-{}", env_id.chars().take(36).collect::<String>())
    }

    async fn ensure_tenant_network(&self, network: &str) -> DriverResult<()> {
        let inspect = Command::new(&self.config.runtime)
            .args(["network", "inspect", network])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} network inspect: {e}", self.config.runtime)))?;
        if inspect.status.success() {
            return Ok(());
        }
        let create = Command::new(&self.config.runtime)
            .args([
                "network",
                "create",
                "--driver",
                "bridge",
                "--label",
                "managed-by=ae-infra",
                network,
            ])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} network create: {e}", self.config.runtime)))?;
        if !create.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&create.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ComputeDriver for DockerDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Docker
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let network = tenant_pool_name(&self.config.network_prefix, &req.tenant_id);
        let container_name = req
            .config
            .get("container_name")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| Self::container_name(&req.env_id));
        let image = req
            .image_or_template
            .as_deref()
            .or_else(|| req.config.get("image").and_then(|v| v.as_str()))
            .unwrap_or(&self.config.default_image)
            .to_string();

        self.ensure_tenant_network(&network).await?;

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            container_name.clone(),
            "--network".to_string(),
            network.clone(),
            "--label".to_string(),
            format!("ae.tenant_id={}", req.tenant_id),
            "--label".to_string(),
            format!("ae.env_id={}", req.env_id),
            "--label".to_string(),
            format!("ae.allocation_mode={:?}", req.allocation_mode),
        ];

        if let Some(port) = req.config.get("publish_port").and_then(|v| v.as_str()) {
            args.push("-p".into());
            args.push(port.into());
        }

        let pass_kvm = req
            .config
            .get("pass_kvm")
            .and_then(|v| v.as_bool())
            .unwrap_or(self.config.pass_kvm);
        if pass_kvm {
            args.push("--device".into());
            args.push("/dev/kvm".into());
            args.push("--device".into());
            args.push("/dev/vhost-vsock".into());
        }

        args.push(image.clone());

        let out = Command::new(&self.config.runtime)
            .args(&args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} run: {e}", self.config.runtime)))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }

        let container_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut metadata: BTreeMap<String, Value> = BTreeMap::new();
        metadata.insert("runtime".into(), json!(self.config.runtime));
        metadata.insert("container_name".into(), json!(container_name));
        metadata.insert("container_id".into(), json!(container_id));
        metadata.insert("image".into(), json!(image));
        metadata.insert("network".into(), json!(network));

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::Docker,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Running,
            endpoint: Some(format!("docker://{container_name}")),
            resource_pool: Some(network),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        let out = Command::new(&self.config.runtime)
            .args(["start", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} start {name}: {e}", self.config.runtime)))?;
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
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        let out = Command::new(&self.config.runtime)
            .args(["stop", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} stop {name}: {e}", self.config.runtime)))?;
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

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        let out = Command::new(&self.config.runtime)
            .args(["rm", "-f", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} rm -f {name}: {e}", self.config.runtime)))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        let out = Command::new(&self.config.runtime)
            .args(["inspect", "-f", "{{.State.Status}}", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{} inspect {name}: {e}", self.config.runtime)))?;
        if !out.status.success() {
            return Ok(EnvironmentStatus::Destroyed);
        }
        let st = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(match st.as_str() {
            "running" => EnvironmentStatus::Running,
            "created" | "restarting" => EnvironmentStatus::Provisioning,
            "exited" | "paused" => EnvironmentStatus::Stopped,
            "dead" => EnvironmentStatus::Error,
            _ => EnvironmentStatus::Stopped,
        })
    }
}
