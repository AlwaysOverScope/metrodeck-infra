pub mod cloud_vm;
pub mod digitalocean;
pub mod docker;
pub mod local;
pub mod proxmox;
pub mod ssh_pool;

use std::collections::HashMap;
use std::sync::Arc;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, LocalDriverConfig, ProvisionerConfig,
    SessionAllocationMode,
};
use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

pub use cloud_vm::CloudVmDriver;
pub use digitalocean::DigitalOceanDriver;
pub use docker::DockerDriver;
pub use local::LocalDriver;
pub use proxmox::ProxmoxDriver;
pub use ssh_pool::SshPoolDriver;

#[derive(Debug, Error)]
pub enum DriverError {
    #[error("driver configuration error: {0}")]
    Config(String),
    #[error("driver HTTP error: {0}")]
    Http(String),
    #[error("driver command failed: {0}")]
    Command(String),
    #[error("driver '{0}' is not enabled on this infra")]
    NotEnabled(DriverKind),
}

pub type DriverResult<T> = Result<T, DriverError>;

/// Uniform provisioning request handed to a `ComputeDriver`.
#[derive(Debug, Clone)]
pub struct ProvisionRequest {
    pub env_id: String,
    pub tenant_id: String,
    pub name: String,
    pub allocation_mode: SessionAllocationMode,
    pub image_or_template: Option<String>,
    pub config: Value,
}

/// Uniform trait implemented by every compute backend in `ae-infra`.
#[async_trait]
pub trait ComputeDriver: Send + Sync {
    fn kind(&self) -> DriverKind;
    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment>;
    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment>;
    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment>;
    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()>;
    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus>;
}

/// Sanitize a `tenant_id` into a Proxmox pool / Docker network / cloud tag name (`ae-tenant-<id>`).
pub fn tenant_pool_name(prefix: &str, tenant_id: &str) -> String {
    let clean: String = tenant_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    let suffix = if trimmed.is_empty() {
        "default"
    } else {
        &trimmed[..trimmed.len().min(32)]
    };
    format!("{}-{suffix}", prefix.trim_end_matches('-'))
}

/// Registry of active compute drivers constructed from `ProvisionerConfig`.
pub struct DriverRegistry {
    drivers: HashMap<DriverKind, Arc<dyn ComputeDriver>>,
}

impl DriverRegistry {
    pub fn from_config(cfg: &ProvisionerConfig) -> Self {
        let mut drivers: HashMap<DriverKind, Arc<dyn ComputeDriver>> = HashMap::new();

        // Always register LocalDriver if configured or selected as default.
        if let Some(local_cfg) = &cfg.local {
            drivers.insert(
                DriverKind::Local,
                Arc::new(LocalDriver::new(local_cfg.clone())),
            );
        } else if cfg.default_driver == DriverKind::Local {
            drivers.insert(
                DriverKind::Local,
                Arc::new(LocalDriver::new(LocalDriverConfig::default())),
            );
        }

        if let Some(docker_cfg) = &cfg.docker {
            drivers.insert(
                DriverKind::Docker,
                Arc::new(DockerDriver::new(docker_cfg.clone())),
            );
        }
        if let Some(pve_cfg) = &cfg.proxmox {
            drivers.insert(
                DriverKind::Proxmox,
                Arc::new(ProxmoxDriver::new(pve_cfg.clone())),
            );
        }
        if let Some(do_cfg) = &cfg.digitalocean {
            drivers.insert(
                DriverKind::Digitalocean,
                Arc::new(DigitalOceanDriver::new(do_cfg.clone())),
            );
        }
        if let Some(cloud_cfg) = &cfg.cloud_vm {
            drivers.insert(
                DriverKind::CloudVm,
                Arc::new(CloudVmDriver::new(cloud_cfg.clone())),
            );
        }
        if let Some(ssh_cfg) = &cfg.ssh_pool {
            drivers.insert(
                DriverKind::SshPool,
                Arc::new(SshPoolDriver::new(ssh_cfg.clone())),
            );
        }

        Self { drivers }
    }

    pub fn get(&self, kind: DriverKind) -> DriverResult<Arc<dyn ComputeDriver>> {
        self.drivers
            .get(&kind)
            .cloned()
            .ok_or(DriverError::NotEnabled(kind))
    }

    pub fn enabled_kinds(&self) -> Vec<DriverKind> {
        let mut kinds: Vec<DriverKind> = self.drivers.keys().copied().collect();
        kinds.sort_by_key(|k| k.to_string());
        kinds
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::CloudVmDriverConfig;
    use serde_json::json;

    #[test]
    fn sanitizes_tenant_pool_names() {
        assert_eq!(
            tenant_pool_name("ae-tenant", "auth0|Alice.Smith@Example.com"),
            "ae-tenant-auth0-alice-smith-example-com"
        );
        assert_eq!(tenant_pool_name("ae-tenant", "user-42"), "ae-tenant-user-42");
    }

    #[tokio::test]
    async fn local_and_cloud_vm_drivers_provision_and_destroy() {
        let cfg = ProvisionerConfig {
            default_driver: DriverKind::Local,
            default_allocation_mode: SessionAllocationMode::SharedHost,
            local: Some(LocalDriverConfig::default()),
            cloud_vm: Some(CloudVmDriverConfig::default()),
            ..Default::default()
        };
        let registry = DriverRegistry::from_config(&cfg);

        let local = registry.get(DriverKind::Local).unwrap();
        let env = local
            .provision(&ProvisionRequest {
                env_id: "env-1".into(),
                tenant_id: "tenant-a".into(),
                name: "dev-box".into(),
                allocation_mode: SessionAllocationMode::SharedHost,
                image_or_template: None,
                config: json!({}),
            })
            .await
            .unwrap();
        assert_eq!(env.tenant_id, "tenant-a");
        assert_eq!(env.resource_pool.as_deref(), Some("ae-tenant-tenant-a"));
        assert_eq!(env.status, EnvironmentStatus::Running);
        assert_eq!(local.status(&env).await.unwrap(), EnvironmentStatus::Running);
        local.destroy(&env).await.unwrap();

        let cloud = registry.get(DriverKind::CloudVm).unwrap();
        let vm = cloud
            .provision(&ProvisionRequest {
                env_id: "env-2".into(),
                tenant_id: "tenant-b".into(),
                name: "ephemeral-vm".into(),
                allocation_mode: SessionAllocationMode::VmPerSession,
                image_or_template: None,
                config: json!({}),
            })
            .await
            .unwrap();
        assert_eq!(vm.driver, DriverKind::CloudVm);
        assert_eq!(vm.resource_pool.as_deref(), Some("ae-tenant-tenant-b"));
        cloud.destroy(&vm).await.unwrap();
    }
}
