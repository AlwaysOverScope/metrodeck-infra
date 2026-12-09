use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use metrodeck_infra_protocol::{
    CloudVmDriverConfig, ComputeEnvironment, DriverKind, EnvironmentStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, SsrfSafeDnsResolver,
    tenant_pool_name, validate_and_resolve_https_url, validate_dns_label,
};

/// Generic cloud-init VM driver (Hetzner, AWS, Vultr, GCP, Fly, or custom webhook API).
pub struct CloudVmDriver {
    config: CloudVmDriverConfig,
    http: reqwest::Client,
}

impl CloudVmDriver {
    pub fn new(config: CloudVmDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(true)))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(25))
            .build()
            .expect("failed to build SSRF-hardened CloudVm HTTP client");
        Self { config, http }
    }

    fn validate_cloud_init_field(field: &str, value: &str) -> DriverResult<()> {
        if value.is_empty() || value.len() > 128 {
            return Err(DriverError::Config(format!(
                "cloud_vm {field} must be 1..=128 characters"
            )));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Err(DriverError::Config(format!(
                "cloud_vm {field} must not contain CR, LF, or NUL bytes"
            )));
        }
        if !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '/'))
        {
            return Err(DriverError::Config(format!(
                "cloud_vm {field} contains disallowed characters"
            )));
        }
        Ok(())
    }

    /// Render a tenant-scoped cloud-init userdata script for bootstrapping `ae-infra` on a new VM.
    pub fn render_cloud_init(&self, req: &ProvisionRequest, pool: &str) -> DriverResult<String> {
        // Strict DNS-label validation for req.name prevents YAML/template metacharacters like `|` or `:`.
        validate_dns_label(&req.name)?;
        Self::validate_cloud_init_field("env_id", &req.env_id)?;
        Self::validate_cloud_init_field("tenant_id", &req.tenant_id)?;
        Self::validate_cloud_init_field("pool", pool)?;
        let vendor = if self.config.vendor.is_empty() {
            "custom"
        } else {
            Self::validate_cloud_init_field("vendor", &self.config.vendor)?;
            self.config.vendor.as_str()
        };

        if let Some(tpl) = &self.config.cloud_init_template {
            return Ok(tpl
                .replace("{{TENANT_ID}}", &req.tenant_id)
                .replace("{{ENV_ID}}", &req.env_id)
                .replace("{{POOL}}", pool)
                .replace("{{NAME}}", &req.name));
        }
        let env_json = serde_json::to_string(&json!({
            "env_id": req.env_id,
            "tenant_id": req.tenant_id,
            "pool": pool,
            "vendor": vendor,
        }))
        .map_err(|e| DriverError::Config(format!("failed to serialize cloud-init env JSON: {e}")))?;
        Ok(format!(
            "#cloud-config\n\
             package_update: true\n\
             write_files:\n\
             - path: /etc/auto-entity-infra/env.json\n\
               content: |\n\
                 {env_json}\n"
        ))
    }

    async fn call_webhook(&self, url: Option<&str>, payload: &Value) -> DriverResult<Option<Value>> {
        let Some(url) = url.filter(|u| !u.trim().is_empty()) else {
            return Ok(None);
        };
        let validated = validate_and_resolve_https_url(url, true).await?;
        let mut req = self.http.post(validated).json(payload);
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

    fn build_provision_payload(
        &self,
        req: &ProvisionRequest,
        pool: &str,
        cloud_init: &str,
    ) -> Value {
        // Never forward untrusted req.config for non-admin tenants.
        let safe_config = if req.is_admin {
            req.config.clone()
        } else {
            json!({})
        };
        json!({
            "action": "provision",
            "env_id": req.env_id,
            "tenant_id": req.tenant_id,
            "pool": pool,
            "name": req.name,
            "vendor": self.config.vendor,
            "region": self.config.region,
            "allocation_mode": req.allocation_mode,
            "cloud_init": cloud_init,
            "config": safe_config,
        })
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
        let cloud_init = self.render_cloud_init(req, &pool)?;

        let payload = self.build_provision_payload(req, &pool, &cloud_init);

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

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    #[test]
    fn rejects_yaml_injection_and_serializes_valid_json() {
        let drv = CloudVmDriver::new(CloudVmDriverConfig {
            vendor: "hetzner".into(),
            region: "fsn1".into(),
            ..Default::default()
        });
        let valid = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "oidc:alice@example.com".into(),
            name: "my-vm".into(),
            allocation_mode: SessionAllocationMode::VmPerSession,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };
        let pool = tenant_pool_name("ae-tenant", &valid.tenant_id);
        let rendered = drv.render_cloud_init(&valid, &pool).unwrap();
        assert!(rendered.starts_with("#cloud-config\n"));
        let json_line = rendered.lines().last().unwrap().trim();
        let parsed: Value = serde_json::from_str(json_line).unwrap();
        assert_eq!(parsed["env_id"], "env-1");
        assert_eq!(parsed["tenant_id"], "oidc:alice@example.com");
        assert_eq!(parsed["vendor"], "hetzner");

        // Reject YAML block scalar `|` in tenant_id (INFRA-R3-L2)
        let pipe_tenant = ProvisionRequest {
            tenant_id: "auth0|alice@example.com".into(),
            ..valid.clone()
        };
        assert!(drv.render_cloud_init(&pipe_tenant, &pool).is_err());

        // YAML newline injection in name
        let bad_name = ProvisionRequest {
            name: "vm\nruncmd:\n  - id".into(),
            ..valid.clone()
        };
        assert!(drv.render_cloud_init(&bad_name, &pool).is_err());

        // NUL byte or quote injection in tenant_id
        let bad_tenant = ProvisionRequest {
            tenant_id: "alice\"}\nruncmd: [id]".into(),
            ..valid.clone()
        };
        assert!(drv.render_cloud_init(&bad_tenant, &pool).is_err());

        let bad_nul = ProvisionRequest {
            env_id: "env\0bad".into(),
            ..valid.clone()
        };
        assert!(drv.render_cloud_init(&bad_nul, &pool).is_err());

        // Reject YAML block scalar `|` and mapping `:` in req.name
        for bad in ["vm|evil", "vm:evil", "-leading", "bad_underscore", "has.dot"] {
            let r = ProvisionRequest {
                name: bad.into(),
                ..valid.clone()
            };
            assert!(
                drv.render_cloud_init(&r, &pool).is_err(),
                "expected name '{bad}' to be rejected"
            );
        }

        // Non-admin req.config is stripped before webhook forwarding; admin req.config is preserved
        let non_admin_req = ProvisionRequest {
            config: json!({ "instance_type": "gpu-h100-8x", "ssh_keys": ["attacker"] }),
            is_admin: false,
            ..valid.clone()
        };
        let non_admin_payload = drv.build_provision_payload(&non_admin_req, &pool, &rendered);
        assert_eq!(non_admin_payload["config"], json!({}));

        let admin_req = ProvisionRequest {
            config: json!({ "instance_type": "cpx31" }),
            is_admin: true,
            ..valid
        };
        let admin_payload = drv.build_provision_payload(&admin_req, &pool, &rendered);
        assert_eq!(admin_payload["config"], json!({ "instance_type": "cpx31" }));
    }
}
