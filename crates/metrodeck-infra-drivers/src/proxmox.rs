use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, ProxmoxDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

/// Proxmox VE REST API driver supporting template cloning, per-tenant resource pools
/// (`ae-tenant-<id>`), and VM/LXC lifecycle operations.
pub struct ProxmoxDriver {
    config: ProxmoxDriverConfig,
    next_vmid: AtomicU64,
}

impl ProxmoxDriver {
    pub fn new(config: ProxmoxDriverConfig) -> Self {
        let start = config.vmid_start.max(100);
        Self {
            config,
            next_vmid: AtomicU64::new(start),
        }
    }

    fn build_client(&self) -> DriverResult<reqwest::Client> {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(self.config.insecure_tls)
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|e| DriverError::Http(e.to_string()))
    }

    fn auth_header(&self) -> Option<String> {
        if self.config.token_id.trim().is_empty() {
            return None;
        }
        let secret = std::env::var(&self.config.token_secret_env)
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        Some(format!("PVEAPIToken={}={}", self.config.token_id, secret))
    }

    fn base_url(&self) -> DriverResult<String> {
        let url = self.config.api_url.trim_end_matches('/');
        if url.is_empty() {
            return Err(DriverError::Config(
                "proxmox driver requires provisioner.proxmox.api_url".into(),
            ));
        }
        Ok(url.to_string())
    }

    async fn ensure_tenant_pool(&self, client: &reqwest::Client, pool: &str) -> DriverResult<()> {
        let base = self.base_url()?;
        let url = format!("{base}/pools");
        let mut req = client.post(&url).form(&[
            ("poolid", pool),
            ("comment", "Auto-Entity tenant isolation pool"),
        ]);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        // Pool creation is idempotent; ignore 400/409 "already exists".
        let _ = req.send().await;
        Ok(())
    }

    fn extract_vmid(env: &ComputeEnvironment) -> DriverResult<(String, String, u64)> {
        let node = env
            .metadata
            .get("node")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::Config("missing metadata.node".into()))?
            .to_string();
        let vm_type = env
            .metadata
            .get("vm_type")
            .and_then(|v| v.as_str())
            .unwrap_or("qemu")
            .to_string();
        let vmid = env
            .metadata
            .get("vmid")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| DriverError::Config("missing metadata.vmid".into()))?;
        Ok((node, vm_type, vmid))
    }
}

#[async_trait]
impl ComputeDriver for ProxmoxDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Proxmox
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let base = self.base_url()?;
        let client = self.build_client()?;
        let pool = tenant_pool_name(&self.config.pool_prefix, &req.tenant_id);
        let node = req
            .config
            .get("node")
            .and_then(|v| v.as_str())
            .unwrap_or(&self.config.node)
            .to_string();
        let vm_type = req
            .config
            .get("vm_type")
            .and_then(|v| v.as_str())
            .unwrap_or(&self.config.vm_type)
            .to_string();
        let vmid = req
            .config
            .get("vmid")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| self.next_vmid.fetch_add(1, Ordering::Relaxed));
        let template_vmid = req
            .image_or_template
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| req.config.get("template_vmid").and_then(|v| v.as_u64()))
            .or(self.config.template_vmid);

        self.ensure_tenant_pool(&client, &pool).await?;

        if let Some(tpl) = template_vmid {
            let clone_url = format!("{base}/nodes/{node}/{vm_type}/{tpl}/clone");
            let mut clone_req = client.post(&clone_url).form(&[
                ("newid", vmid.to_string()),
                ("name", req.name.clone()),
                ("pool", pool.clone()),
                ("full", "1".to_string()),
            ]);
            if let Some(auth) = self.auth_header() {
                clone_req = clone_req.header("Authorization", auth);
            }
            let resp = clone_req
                .send()
                .await
                .map_err(|e| DriverError::Http(format!("proxmox clone: {e}")))?;
            if !resp.status().is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(DriverError::Http(format!("proxmox clone failed: {body}")));
            }
        }

        let start_url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/start");
        let mut start_req = client.post(&start_url);
        if let Some(auth) = self.auth_header() {
            start_req = start_req.header("Authorization", auth);
        }
        let resp = start_req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox start: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!("proxmox start failed: {body}")));
        }

        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!(node));
        metadata.insert("vm_type".into(), json!(vm_type));
        metadata.insert("vmid".into(), json!(vmid));
        metadata.insert("pool".into(), json!(pool));
        if let Some(tpl) = template_vmid {
            metadata.insert("template_vmid".into(), json!(tpl));
        }

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::Proxmox,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Running,
            endpoint: Some(format!("pve://{node}/{vm_type}/{vmid}")),
            resource_pool: Some(pool),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let base = self.base_url()?;
        let client = self.build_client()?;
        let (node, vm_type, vmid) = Self::extract_vmid(env)?;
        let url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/start");
        let mut req = client.post(&url);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox start: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!("proxmox start failed: {body}")));
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let base = self.base_url()?;
        let client = self.build_client()?;
        let (node, vm_type, vmid) = Self::extract_vmid(env)?;
        let url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/shutdown");
        let mut req = client.post(&url);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox shutdown: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!("proxmox shutdown failed: {body}")));
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        let base = self.base_url()?;
        let client = self.build_client()?;
        let (node, vm_type, vmid) = Self::extract_vmid(env)?;

        // Attempt stop before delete.
        let stop_url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/stop");
        let mut stop_req = client.post(&stop_url);
        if let Some(auth) = self.auth_header() {
            stop_req = stop_req.header("Authorization", auth);
        }
        let _ = stop_req.send().await;

        let del_url = format!("{base}/nodes/{node}/{vm_type}/{vmid}");
        let mut del_req = client.delete(&del_url);
        if let Some(auth) = self.auth_header() {
            del_req = del_req.header("Authorization", auth);
        }
        let resp = del_req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox destroy: {e}")))?;
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!("proxmox destroy failed: {body}")));
        }
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        let base = self.base_url()?;
        let client = self.build_client()?;
        let (node, vm_type, vmid) = Self::extract_vmid(env)?;
        let url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/current");
        let mut req = client.get(&url);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox status: {e}")))?;
        if !resp.status().is_success() {
            return Ok(EnvironmentStatus::Error);
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let st = body
            .pointer("/data/status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        Ok(match st {
            "running" => EnvironmentStatus::Running,
            "stopped" => EnvironmentStatus::Stopped,
            _ => EnvironmentStatus::Error,
        })
    }
}
