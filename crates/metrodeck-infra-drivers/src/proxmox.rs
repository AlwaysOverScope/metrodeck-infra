use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, ProxmoxDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name,
    validate_dns_label, validate_proxmox_node, validate_proxmox_vm_type, validate_proxmox_vmid,
};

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
        validate_proxmox_node(&node)?;
        validate_proxmox_vm_type(&vm_type)?;
        validate_proxmox_vmid(vmid)?;
        Ok((node, vm_type, vmid))
    }

    fn resolve_provision_params(
        &self,
        req: &ProvisionRequest,
    ) -> DriverResult<(String, String, u64, Option<u64>)> {
        validate_dns_label(&req.name)?;

        let (node, vm_type, vmid, template_vmid) = if req.is_admin {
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
            (node, vm_type, vmid, template_vmid)
        } else {
            // Non-admin tenants never control node, vm_type, vmid, or template_vmid.
            let vmid = self.next_vmid.fetch_add(1, Ordering::Relaxed);
            (
                self.config.node.clone(),
                self.config.vm_type.clone(),
                vmid,
                self.config.template_vmid,
            )
        };

        validate_proxmox_node(&node)?;
        let vm_type = validate_proxmox_vm_type(&vm_type)?.to_string();
        let vmid = validate_proxmox_vmid(vmid)?;
        if let Some(tpl) = template_vmid {
            validate_proxmox_vmid(tpl)?;
        }

        Ok((node, vm_type, vmid, template_vmid))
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
        let (node, vm_type, vmid, template_vmid) = self.resolve_provision_params(req)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    fn sample_driver() -> ProxmoxDriver {
        ProxmoxDriver::new(ProxmoxDriverConfig {
            api_url: "https://pve.lan:8006/api2/json".into(),
            node: "pve1".into(),
            vm_type: "qemu".into(),
            template_vmid: Some(9000),
            vmid_start: 3000,
            ..Default::default()
        })
    }

    #[test]
    fn non_admin_cannot_override_vmid_node_type_or_template() {
        let drv = sample_driver();
        let req = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "alice-dev".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: Some("100".into()),
            config: json!({
                "node": "other-node",
                "vm_type": "lxc",
                "vmid": 101,
                "template_vmid": 102
            }),
            is_admin: false,
        };
        let (node, vm_type, vmid, tpl) = drv.resolve_provision_params(&req).unwrap();
        assert_eq!(node, "pve1");
        assert_eq!(vm_type, "qemu");
        assert_eq!(vmid, 3000);
        assert_eq!(tpl, Some(9000));
    }

    #[test]
    fn rejects_invalid_node_vm_type_vmid_and_name() {
        let drv = sample_driver();
        // Path traversal node via admin override
        let bad_node = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "admin".into(),
            name: "valid-name".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({ "node": "../cluster" }),
            is_admin: true,
        };
        assert!(drv.resolve_provision_params(&bad_node).is_err());

        // Invalid vm_type
        let bad_type = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "admin".into(),
            name: "valid-name".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({ "vm_type": "qemu/../../access" }),
            is_admin: true,
        };
        assert!(drv.resolve_provision_params(&bad_type).is_err());

        // Out-of-range vmid
        let bad_vmid = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "admin".into(),
            name: "valid-name".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({ "vmid": 50 }),
            is_admin: true,
        };
        assert!(drv.resolve_provision_params(&bad_vmid).is_err());

        // Unsafe name
        let bad_name = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "bad name; rm -rf /".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };
        assert!(drv.resolve_provision_params(&bad_name).is_err());
    }
}
