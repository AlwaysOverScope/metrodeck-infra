use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DigitalOceanDriverConfig, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, SsrfSafeDnsResolver,
    tenant_pool_name, validate_and_resolve_https_url, validate_digitalocean_api_url,
};

/// DigitalOcean Droplets v2 API compute driver.
pub struct DigitalOceanDriver {
    config: DigitalOceanDriverConfig,
    http: reqwest::Client,
}

impl DigitalOceanDriver {
    pub fn new(config: DigitalOceanDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(false)))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(25))
            .build()
            .expect("failed to build SSRF-hardened DigitalOcean HTTP client");
        Self { config, http }
    }

    async fn validated_base_url(&self) -> DriverResult<String> {
        let base = self.config.api_url.trim().trim_end_matches('/');
        validate_digitalocean_api_url(base)?;
        validate_and_resolve_https_url(base, false).await?;
        Ok(base.to_string())
    }

    fn resolve_token(&self) -> DriverResult<String> {
        std::env::var(&self.config.token_env)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DriverError::Config(format!(
                    "DigitalOcean API token not set in env var '{}'",
                    self.config.token_env
                ))
            })
    }

    fn droplet_id(env: &ComputeEnvironment) -> DriverResult<u64> {
        let val = env
            .metadata
            .get("droplet_id")
            .ok_or_else(|| DriverError::Config("missing metadata.droplet_id".into()))?;
        if let Some(n) = val.as_u64() {
            return Ok(n);
        }
        if let Some(s) = val.as_str() {
            if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
                return s
                    .parse::<u64>()
                    .map_err(|_| DriverError::Config(format!("invalid metadata.droplet_id '{s}'")));
            }
        }
        Err(DriverError::Config(
            "metadata.droplet_id must be a digits-only u64".into(),
        ))
    }

    fn resolve_provision_spec(&self, req: &ProvisionRequest) -> (String, String, String) {
        if req.is_admin {
            let region = req
                .config
                .get("region")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.config.region)
                .to_string();
            let size = req
                .config
                .get("size")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.config.size)
                .to_string();
            let image = req
                .image_or_template
                .as_deref()
                .or_else(|| req.config.get("image").and_then(|v| v.as_str()))
                .unwrap_or(&self.config.image)
                .to_string();
            (region, size, image)
        } else {
            (
                self.config.region.clone(),
                self.config.size.clone(),
                self.config.image.clone(),
            )
        }
    }

    async fn send_action(&self, droplet_id: u64, action_type: &str) -> DriverResult<()> {
        let token = self.resolve_token()?;
        let base = self.validated_base_url().await?;
        let url = format!("{base}/droplets/{droplet_id}/actions");
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&json!({ "type": action_type }))
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("DigitalOcean {action_type}: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "DigitalOcean {action_type} failed: {body}"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ComputeDriver for DigitalOceanDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Digitalocean
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let token = self.resolve_token()?;
        let pool = tenant_pool_name("ae-tenant", &req.tenant_id);
        let (region, size, image) = self.resolve_provision_spec(req);

        let base = self.validated_base_url().await?;
        let url = format!("{base}/droplets");
        let payload = json!({
            "name": format!("ae-{}-{}", pool, req.name),
            "region": region,
            "size": size,
            "image": image,
            "ssh_keys": self.config.ssh_keys,
            "tags": ["ae-infra", pool, format!("env-{}", req.env_id)],
        });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("DigitalOcean create droplet: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "DigitalOcean create droplet failed: {body}"
            )));
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let droplet_id = body
            .pointer("/droplet/id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                DriverError::Http("DigitalOcean response missing numeric /droplet/id".into())
            })?;

        let mut metadata = BTreeMap::new();
        metadata.insert("droplet_id".into(), json!(droplet_id));
        metadata.insert("region".into(), json!(region));
        metadata.insert("size".into(), json!(size));
        metadata.insert("image".into(), json!(image));

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::Digitalocean,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Provisioning,
            endpoint: Some(format!("do://droplet/{droplet_id}")),
            resource_pool: Some(pool),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let id = Self::droplet_id(env)?;
        self.send_action(id, "power_on").await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let id = Self::droplet_id(env)?;
        self.send_action(id, "shutdown").await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        let token = self.resolve_token()?;
        let id = Self::droplet_id(env)?;
        let base = self.validated_base_url().await?;
        let url = format!("{base}/droplets/{id}");
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("DigitalOcean delete droplet: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "DigitalOcean delete droplet failed: {body}"
            )));
        }
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        let token = self.resolve_token()?;
        let id = Self::droplet_id(env)?;
        let base = self.validated_base_url().await?;
        let url = format!("{base}/droplets/{id}");
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("DigitalOcean status: {e}")))?;
        if !resp.status().is_success() {
            return Ok(EnvironmentStatus::Error);
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let st = body
            .pointer("/droplet/status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        Ok(match st {
            "active" => EnvironmentStatus::Running,
            "new" => EnvironmentStatus::Provisioning,
            "off" | "archive" => EnvironmentStatus::Stopped,
            _ => EnvironmentStatus::Error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    #[test]
    fn validates_droplet_id_and_ignores_non_admin_overrides() {
        let drv = DigitalOceanDriver::new(DigitalOceanDriverConfig::default());
        let req = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "box".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: Some("custom-snapshot".into()),
            config: json!({
                "region": "sfo3",
                "size": "g-40vcpu-160gb",
                "image": "attacker-image"
            }),
            is_admin: false,
        };
        let (region, size, image) = drv.resolve_provision_spec(&req);
        assert_eq!(region, drv.config.region);
        assert_eq!(size, drv.config.size);
        assert_eq!(image, drv.config.image);

        let mut env = ComputeEnvironment {
            id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "box".into(),
            driver: DriverKind::Digitalocean,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: None,
            resource_pool: None,
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        env.metadata
            .insert("droplet_id".into(), json!("12345/../other"));
        assert!(DigitalOceanDriver::droplet_id(&env).is_err());

        env.metadata.insert("droplet_id".into(), json!("987654321"));
        assert_eq!(DigitalOceanDriver::droplet_id(&env).unwrap(), 987654321);
    }
}
