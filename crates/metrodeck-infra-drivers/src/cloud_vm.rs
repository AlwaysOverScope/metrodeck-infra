use std::collections::BTreeMap;
use std::time::Duration;

use metrodeck_infra_protocol::{
    CloudVmDriverConfig, ComputeEnvironment, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

/// Generic cloud-init VM driver (Hetzner, AWS, Vultr, GCP, Fly, or custom webhook API).
pub struct CloudVmDriver {
    config: CloudVmDriverConfig,
    http: reqwest::Client,
}

impl CloudVmDriver {
    pub fn new(config: CloudVmDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, http }
    }

    /// Render a tenant-scoped cloud-init userdata script for bootstrapping `ae-infra` on a new VM.
    pub fn render_cloud_init(&self, req: &ProvisionRequest, pool: &str) -> String {
        if let Some(tpl) = &self.config.cloud_init_template {
            return tpl
                .replace("{{TENANT_ID}}", &req.tenant_id)
                .replace("{{ENV_ID}}", &req.env_id)
                .replace("{{POOL}}", pool)
                .replace("{{NAME}}", &req.name);
        }
        format!(
            "#cloud-config\n\
             package_update: true\n\
             write_files:\n\
             - path: /etc/auto-entity-infra/env.json\n\
               content: |\n\
                 {{\"env_id\":\"{}\",\"tenant_id\":\"{}\",\"pool\":\"{}\",\"vendor\":\"{}\"}}\n",
            req.env_id, req.tenant_id, pool, self.config.vendor
        )
    }

    async fn call_webhook(&self, url: Option<&str>, payload: &Value) -> DriverResult<Option<Value>> {
        let Some(url) = url.filter(|u| !u.trim().is_empty()) else {
            return Ok(None);
        };
        let mut req = self.http.post(url).json(payload);
        if let Some(env_name) = &self.config.token_env {
            if let Ok(tok) = std::env::var(env_name) {
                if !tok.trim().is_empty() {
                    req = req.bearer_auth(tok);
                }
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("cloud_vm webhook {url}: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "cloud_vm webhook {url} failed: {body}"
            )));
        }
        Ok(resp.json::<Value>().await.ok())
    }
}

#[async_trait]
impl ComputeDriver for CloudVmDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::CloudVm
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let pool = tenant_pool_name("ae-tenant", &req.tenant_id);
        let cloud_init = self.render_cloud_init(req, &pool);

        let payload = json!({
            "action": "provision",
            "env_id": req.env_id,
            "tenant_id": req.tenant_id,
            "pool": pool,
            "name": req.name,
            "vendor": self.config.vendor,
            "region": self.config.region,
            "allocation_mode": req.allocation_mode,
            "cloud_init": cloud_init,
            "config": req.config,
        });

        let webhook_resp = self
            .call_webhook(self.config.provision_webhook.as_deref(), &payload)
            .await?;

        let endpoint = webhook_resp
            .as_ref()
            .and_then(|v| v.get("endpoint").and_then(|e| e.as_str()))
            .map(String::from)
            .or_else(|| {
                Some(format!(
                    "cloud://{}@{}/{}",
                    self.config.vendor, self.config.region, req.env_id
                ))
            });

        let mut metadata = BTreeMap::new();
        metadata.insert("vendor".into(), json!(self.config.vendor));
        metadata.insert("region".into(), json!(self.config.region));
        metadata.insert("pool".into(), json!(pool));
        metadata.insert("cloud_init_bytes".into(), json!(cloud_init.len()));

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::CloudVm,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Running,
            endpoint,
            resource_pool: Some(pool),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let payload = json!({ "action": "start", "env_id": env.id, "tenant_id": env.tenant_id });
        self.call_webhook(self.config.start_webhook.as_deref(), &payload)
            .await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let payload = json!({ "action": "stop", "env_id": env.id, "tenant_id": env.tenant_id });
        self.call_webhook(self.config.stop_webhook.as_deref(), &payload)
            .await?;
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        let payload = json!({ "action": "destroy", "env_id": env.id, "tenant_id": env.tenant_id });
        self.call_webhook(self.config.destroy_webhook.as_deref(), &payload)
            .await?;
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        Ok(env.status)
    }
}
