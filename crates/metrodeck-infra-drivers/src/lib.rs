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
    pub is_admin: bool,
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

/// Sanitize a `tenant_id` into a collision-resistant Proxmox pool / Docker network / cloud tag
/// name (`<prefix>-<sanitized_prefix>-<sha256_8hex>`).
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
    let truncated = if trimmed.is_empty() {
        "default"
    } else {
        &trimmed[..trimmed.len().min(32)]
    }
    .trim_end_matches('-');
    let suffix = if truncated.is_empty() {
        "default"
    } else {
        truncated
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, tenant_id.as_bytes());
    let mut hash8 = String::with_capacity(8);
    for b in &digest.as_ref()[..4] {
        hash8.push_str(&format!("{b:02x}"));
    }
    format!("{}-{suffix}-{hash8}", prefix.trim_end_matches('-'))
}

/// Validate a systemd `.service` unit name (`^[A-Za-z0-9@._-]+\.service$`, no leading `-` or `.`, no `..`).
pub fn validate_systemd_unit(unit: &str) -> DriverResult<()> {
    let u = unit.trim();
    if u.is_empty() || u.len() > 128 {
        return Err(DriverError::Config(
            "systemd_unit must be 1..=128 characters".into(),
        ));
    }
    if !u.ends_with(".service") || u.len() == ".service".len() {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' must end with '.service'"
        )));
    }
    if u.starts_with('-') || u.starts_with('.') || u.contains("..") {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' has invalid leading character or '..'"
        )));
    }
    if !u
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
    {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate container runtime binary name (`"docker"` or `"podman"`).
pub fn validate_docker_runtime(runtime: &str) -> DriverResult<&'static str> {
    match runtime.trim() {
        "docker" => Ok("docker"),
        "podman" => Ok("podman"),
        other => Err(DriverError::Config(format!(
            "unsupported container runtime '{other}' (allowed: 'docker', 'podman')"
        ))),
    }
}

/// Validate an SSH pool target against `^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+$` (no leading `-`).
pub fn validate_ssh_target(target: &str) -> DriverResult<()> {
    let t = target.trim();
    if t.is_empty() || t.len() > 255 {
        return Err(DriverError::Config(
            "ssh_target must be 1..=255 characters".into(),
        ));
    }
    if t.starts_with('-') {
        return Err(DriverError::Config(format!(
            "ssh_target '{t}' must not start with '-'"
        )));
    }
    let (user_opt, host) = match t.split_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, t),
    };
    if let Some(user) = user_opt {
        if user.is_empty()
            || user.starts_with('-')
            || !user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(DriverError::Config(format!(
                "ssh_target '{t}' has invalid user component"
            )));
        }
    }
    if host.is_empty()
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(DriverError::Config(format!(
            "ssh_target '{t}' has invalid host component"
        )));
    }
    Ok(())
}

/// Validate a Proxmox node name (`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`).
pub fn validate_proxmox_node(node: &str) -> DriverResult<()> {
    let bytes = node.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' must be 1..=63 characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || node.contains("..") {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' contains invalid leading character or '..'"
        )));
    }
    if !node
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate a Proxmox VM type (`"qemu"` or `"lxc"`).
pub fn validate_proxmox_vm_type(vm_type: &str) -> DriverResult<&'static str> {
    match vm_type {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        other => Err(DriverError::Config(format!(
            "proxmox vm_type '{other}' must be 'qemu' or 'lxc'"
        ))),
    }
}

/// Validate a Proxmox VMID (`100..=999_999_999`).
pub fn validate_proxmox_vmid(vmid: u64) -> DriverResult<u64> {
    if (100..=999_999_999).contains(&vmid) {
        Ok(vmid)
    } else {
        Err(DriverError::Config(format!(
            "proxmox vmid {vmid} out of valid range 100..=999999999"
        )))
    }
}

/// Validate a DNS-label safe name (`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`).
pub fn validate_dns_label(name: &str) -> DriverResult<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(DriverError::Config(format!(
            "name '{name}' must be 1..=63 characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(DriverError::Config(format!(
            "name '{name}' must start and end with an ASCII alphanumeric character"
        )));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(DriverError::Config(format!(
            "name '{name}' must contain only ASCII alphanumerics and '-'"
        )));
    }
    Ok(())
}

/// Validate a loopback-only HTTP(S) URL (`http(s)://127.0.0.1[:port]` or `http(s)://[::1][:port]`).
pub fn validate_loopback_http_url(raw: &str) -> DriverResult<()> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| DriverError::Config(format!("invalid loopback endpoint URL '{raw}': {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(DriverError::Config(format!(
                "lockai_endpoint scheme '{other}' must be http or https"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DriverError::Config(
            "lockai_endpoint must not contain embedded credentials".into(),
        ));
    }
    let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1") | Some("[::1]"));
    if !is_loopback {
        return Err(DriverError::Config(format!(
            "lockai_endpoint '{raw}' must target loopback 127.0.0.1 or [::1]"
        )));
    }
    Ok(())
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
    fn sanitizes_tenant_pool_names_with_deterministic_hash_and_no_collisions() {
        let auth0_pool = tenant_pool_name("ae-tenant", "auth0|Alice.Smith@Example.com");
        assert!(auth0_pool.starts_with("ae-tenant-auth0-alice-smith-example-com-"));
        assert_eq!(auth0_pool, tenant_pool_name("ae-tenant", "auth0|Alice.Smith@Example.com"));
        // 8-hex-char SHA-256 suffix
        let suffix = auth0_pool.rsplit('-').next().unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));

        let user42_pool = tenant_pool_name("ae-tenant", "user-42");
        assert!(user42_pool.starts_with("ae-tenant-user-42-"));

        // Punctuation-distinct tenant IDs must never collide
        let p_dot = tenant_pool_name("ae-tenant", "alice.smith");
        let p_under = tenant_pool_name("ae-tenant", "alice_smith");
        let p_dash = tenant_pool_name("ae-tenant", "alice-smith");
        assert_ne!(p_dot, p_under);
        assert_ne!(p_dot, p_dash);
        assert_ne!(p_under, p_dash);

        // Long tenant IDs sharing the same 32-char prefix must never collide
        let long_a = tenant_pool_name(
            "ae-tenant",
            "very-long-tenant-identifier-prefix-0001",
        );
        let long_b = tenant_pool_name(
            "ae-tenant",
            "very-long-tenant-identifier-prefix-0002",
        );
        assert_ne!(long_a, long_b);
        assert!(long_a.len() <= 63);
        assert!(long_b.len() <= 63);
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
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(env.tenant_id, "tenant-a");
        assert_eq!(
            env.resource_pool.as_deref(),
            Some(tenant_pool_name("ae-tenant", "tenant-a").as_str())
        );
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
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(vm.driver, DriverKind::CloudVm);
        assert_eq!(
            vm.resource_pool.as_deref(),
            Some(tenant_pool_name("ae-tenant", "tenant-b").as_str())
        );
        cloud.destroy(&vm).await.unwrap();
    }
}
