use std::collections::BTreeMap;
use std::time::Duration;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DigitalOceanDriverConfig, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

/// DigitalOcean Droplets v2 API compute driver.
pub struct DigitalOceanDriver {
    config: DigitalOceanDriverConfig,
    http: reqwest::Client,
}

impl DigitalOceanDriver {
    pub fn new(config: DigitalOceanDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, http }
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

    fn droplet_id(env: &ComputeEnvironment) -> DriverResult<String> {
        env.metadata
            .get("droplet_id")
            .and_then(|v| {
                v.as_str()
                    .map(String::from)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .ok_or_else(|| DriverError::Config("missing metadata.droplet_id".into()))
    }

    async fn send_action(&self, droplet_id: &str, action_type: &str) -> DriverResult<()> {
        let token = self.resolve_token()?;
        let url = format!(
            "{}/droplets/{droplet_id}/actions",
            self.config.api_url.trim_end_matches('/')
        );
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

        let url = format!("{}/droplets", self.config.api_url.trim_end_matches('/'));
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
            .map(|n| n.to_string())
            .unwrap_or_else(|| req.env_id.clone());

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
        self.send_action(&id, "power_on").await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let id = Self::droplet_id(env)?;
        self.send_action(&id, "shutdown").await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        let token = self.resolve_token()?;
        let id = Self::droplet_id(env)?;
        let url = format!(
            "{}/droplets/{id}",
            self.config.api_url.trim_end_matches('/')
        );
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
        let url = format!(
            "{}/droplets/{id}",
            self.config.api_url.trim_end_matches('/')
        );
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
