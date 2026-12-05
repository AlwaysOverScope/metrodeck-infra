use std::collections::BTreeMap;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DockerDriverConfig, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name,
    validate_dns_label, validate_docker_runtime,
};

/// Docker / Podman driver provisioning isolated containers on per-tenant networks (`ae-tenant-<id>`).
pub struct DockerDriver {
    config: DockerDriverConfig,
}

impl DockerDriver {
    pub fn new(config: DockerDriverConfig) -> Self {
        Self { config }
    }

    fn container_name(env_id: &str) -> String {
        let safe: String = env_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .take(36)
            .collect();
        let trimmed = safe.trim_matches('-');
        let suffix = if trimmed.is_empty() { "env" } else { trimmed };
        format!("ae-env-{suffix}")
    }

    fn validated_runtime(&self) -> DriverResult<&'static str> {
        validate_docker_runtime(&self.config.runtime)
    }

    fn validate_image(image: &str) -> DriverResult<String> {
        let trimmed = image.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(DriverError::Config(
                "container image must be 1..=256 characters".into(),
            ));
        }
        if trimmed.starts_with('-') {
            return Err(DriverError::Config(format!(
                "container image '{trimmed}' must not start with '-'"
            )));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DriverError::Config(format!(
                "container image '{trimmed}' contains whitespace or control characters"
            )));
        }
        Ok(trimmed.to_string())
    }

    fn validate_publish_port(port: &str) -> DriverResult<String> {
        let trimmed = port.trim();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.starts_with('-') {
            return Err(DriverError::Config(format!(
                "invalid publish_port '{trimmed}'"
            )));
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/'))
        {
            return Err(DriverError::Config(format!(
                "publish_port '{trimmed}' contains disallowed characters"
            )));
        }
        Ok(trimmed.to_string())
    }

    fn validate_container_name(name: &str) -> DriverResult<()> {
        if name.is_empty()
            || name.len() > 128
            || name.starts_with('-')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(DriverError::Config(format!(
                "invalid container_name '{name}'"
            )));
        }
        Ok(())
    }

    fn build_run_args(
        &self,
        req: &ProvisionRequest,
        network: &str,
        container_name: &str,
    ) -> DriverResult<(String, Vec<String>)> {
        let requested_image = req
            .image_or_template
            .as_deref()
            .or_else(|| req.config.get("image").and_then(|v| v.as_str()));

        let image = if req.is_admin {
            Self::validate_image(requested_image.unwrap_or(&self.config.default_image))?
        } else {
            if let Some(req_img) = requested_image.map(str::trim).filter(|s| !s.is_empty()) {
                if req_img != self.config.default_image.trim() {
                    return Err(DriverError::Config(
                        "non-admin tenants cannot override container image".into(),
                    ));
                }
            }
            Self::validate_image(&self.config.default_image)?
        };

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            container_name.to_string(),
            "--network".to_string(),
            network.to_string(),
            "--cap-drop=ALL".to_string(),
            "--security-opt=no-new-privileges:true".to_string(),
            "--pids-limit=256".to_string(),
            "--memory=2g".to_string(),
            "--cpus=2".to_string(),
            "--label".to_string(),
            format!("ae.tenant_id={}", req.tenant_id),
            "--label".to_string(),
            format!("ae.env_id={}", req.env_id),
            "--label".to_string(),
            format!("ae.allocation_mode={:?}", req.allocation_mode),
        ];

        // Never expose host ports for non-admins.
        if req.is_admin {
            if let Some(port) = req.config.get("publish_port").and_then(|v| v.as_str()) {
                let valid_port = Self::validate_publish_port(port)?;
                args.push("-p".into());
                args.push(valid_port);
            }
        }

        // Always use server-configured pass_kvm (ignore untrusted tenant req.config["pass_kvm"]).
        if self.config.pass_kvm {
            args.push("--device".into());
            args.push("/dev/kvm".into());
            args.push("--device".into());
            args.push("/dev/vhost-vsock".into());
        }

        args.push("--".into());
        args.push(image.clone());
        Ok((image, args))
    }

    fn build_network_inspect_args(network: &str) -> DriverResult<Vec<String>> {
        validate_dns_label(network)?;
        Ok(vec![
            "network".into(),
            "inspect".into(),
            "--".into(),
            network.into(),
        ])
    }

    fn build_network_create_args(network: &str) -> DriverResult<Vec<String>> {
        validate_dns_label(network)?;
        Ok(vec![
            "network".into(),
            "create".into(),
            "--driver".into(),
            "bridge".into(),
            "--internal".into(),
            "--label".into(),
            "managed-by=ae-infra".into(),
            "--".into(),
            network.into(),
        ])
    }

    async fn ensure_tenant_network(&self, network: &str) -> DriverResult<()> {
        let runtime = self.validated_runtime()?;
        let inspect_args = Self::build_network_inspect_args(network)?;
        let inspect = Command::new(runtime)
            .args(&inspect_args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} network inspect: {e}")))?;
        if inspect.status.success() {
            return Ok(());
        }
        let create_args = Self::build_network_create_args(network)?;
        let create = Command::new(runtime)
            .args(&create_args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} network create: {e}")))?;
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
        let runtime = self.validated_runtime()?;
        validate_dns_label(&self.config.network_prefix)?;
        let network = tenant_pool_name(&self.config.network_prefix, &req.tenant_id);
        // Always generate deterministic container name; ignore untrusted req.config["container_name"].
        let container_name = Self::container_name(&req.env_id);
        let (image, args) = self.build_run_args(req, &network, &container_name)?;

        self.ensure_tenant_network(&network).await?;

        let out = Command::new(runtime)
            .args(&args)
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} run: {e}")))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }

        let container_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut metadata: BTreeMap<String, Value> = BTreeMap::new();
        metadata.insert("runtime".into(), json!(runtime));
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
        let runtime = self.validated_runtime()?;
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        Self::validate_container_name(name)?;
        let out = Command::new(runtime)
            .args(["start", "--", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} start {name}: {e}")))?;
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
        let runtime = self.validated_runtime()?;
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        Self::validate_container_name(name)?;
        let out = Command::new(runtime)
            .args(["stop", "--", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} stop {name}: {e}")))?;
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
        let runtime = self.validated_runtime()?;
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        Self::validate_container_name(name)?;
        let out = Command::new(runtime)
            .args(["rm", "-f", "--", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} rm -f {name}: {e}")))?;
        if !out.status.success() {
            return Err(DriverError::Command(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        let runtime = self.validated_runtime()?;
        let name = env
            .metadata
            .get("container_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.container_name".into()))?;
        Self::validate_container_name(name)?;
        let out = Command::new(runtime)
            .args(["inspect", "-f", "{{.State.Status}}", "--", name])
            .output()
            .await
            .map_err(|e| DriverError::Command(format!("{runtime} inspect {name}: {e}")))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    #[test]
    fn rejects_non_allowlisted_runtime() {
        let drv = DockerDriver::new(DockerDriverConfig {
            runtime: "/bin/sh".into(),
            ..Default::default()
        });
        assert!(drv.validated_runtime().is_err());

        let drv_podman = DockerDriver::new(DockerDriverConfig {
            runtime: "podman".into(),
            ..Default::default()
        });
        assert_eq!(drv_podman.validated_runtime().unwrap(), "podman");
    }

    #[test]
    fn enforces_hardening_flags_and_blocks_tenant_overrides() {
        let drv = DockerDriver::new(DockerDriverConfig::default());
        let req = ProvisionRequest {
            env_id: "env-123".into(),
            tenant_id: "alice".into(),
            name: "sandbox".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({
                "container_name": "victim-container",
                "pass_kvm": true,
                "publish_port": "0.0.0.0:2222:22"
            }),
            is_admin: false,
        };
        let cname = DockerDriver::container_name(&req.env_id);
        assert_eq!(cname, "ae-env-env-123");
        let (img, args) = drv.build_run_args(&req, "ae-tenant-alice-12345678", &cname).unwrap();
        assert_eq!(img, drv.config.default_image);
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(args.contains(&"--pids-limit=256".to_string()));
        assert!(args.contains(&"--memory=2g".to_string()));
        assert!(args.contains(&"--cpus=2".to_string()));
        assert!(!args.contains(&"-p".to_string()));
        assert!(!args.contains(&"--device".to_string()));
        let len = args.len();
        assert_eq!(args[len - 2], "--");
        assert_eq!(args[len - 1], img);

        // Non-admin overriding image is rejected
        let bad_img = ProvisionRequest {
            image_or_template: Some("evil/image:latest".into()),
            ..req.clone()
        };
        assert!(drv.build_run_args(&bad_img, "net", &cname).is_err());

        // Leading dash or whitespace in admin image is rejected
        let flag_img = ProvisionRequest {
            image_or_template: Some("--privileged".into()),
            is_admin: true,
            ..req
        };
        assert!(drv.build_run_args(&flag_img, "net", &cname).is_err());

        // Network inspect/create args use `--`, `--internal`, and reject invalid DNS labels
        let inspect = DockerDriver::build_network_inspect_args("ae-tenant-alice-12345678").unwrap();
        assert_eq!(inspect, vec!["network", "inspect", "--", "ae-tenant-alice-12345678"]);
        let create = DockerDriver::build_network_create_args("ae-tenant-alice-12345678").unwrap();
        assert!(create.contains(&"--internal".to_string()));
        assert_eq!(create[create.len() - 2], "--");
        assert_eq!(create[create.len() - 1], "ae-tenant-alice-12345678");
        assert!(DockerDriver::build_network_create_args("--opt=evil").is_err());
    }
}
