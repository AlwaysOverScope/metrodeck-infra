use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, ProxmoxDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, SsrfSafeDnsResolver,
    tenant_pool_name, validate_and_resolve_https_url, validate_dns_label, validate_https_url_ssrf,
    validate_proxmox_node, validate_proxmox_vm_type, validate_proxmox_vmid,
};

const PROXMOX_TASK_POLL_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const PROXMOX_TASK_POLL_MAX_BACKOFF: Duration = Duration::from_secs(2);
const PROXMOX_TASK_POLL_TIMEOUT: Duration = Duration::from_secs(180);
const PROXMOX_TASK_ABORT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const PROXMOX_STOP_POLL_TIMEOUT: Duration = Duration::from_secs(60);
const PROXMOX_DESTROY_POLL_TIMEOUT: Duration = Duration::from_secs(60);

enum TaskPollError {
    Timeout(DriverError),
    PollFailed(DriverError),
    ExitedError(DriverError),
}

impl TaskPollError {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::Timeout(e) | Self::PollFailed(e) | Self::ExitedError(e) => e,
        }
    }
}

/// Proxmox VE REST API driver supporting template cloning, per-tenant resource pools
/// (`ae-tenant-<id>`), and VM/LXC lifecycle operations.
pub struct ProxmoxDriver {
    config: ProxmoxDriverConfig,
    next_vmid: AtomicU64,
    provision_lock: Mutex<()>,
    vmid_locks: StdMutex<HashMap<u64, Weak<Mutex<()>>>>,
}

impl ProxmoxDriver {
    pub fn new(config: ProxmoxDriverConfig) -> Self {
        let start = config.vmid_start.max(100);
        Self {
            config,
            next_vmid: AtomicU64::new(start),
            provision_lock: Mutex::new(()),
            vmid_locks: StdMutex::new(HashMap::new()),
        }
    }

    /// Return the per-VMID async mutex used to coordinate destructive lifecycle
    /// operations (`destroy_against_base`) and VMID allocation/cloning
    /// (`provision_against_base`) so a recycled VMID can never race across tenants.
    fn vmid_lock(&self, vmid: u64) -> Arc<Mutex<()>> {
        let mut map = self
            .vmid_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = map.get(&vmid).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(vmid, Arc::downgrade(&lock));
        lock
    }

    fn build_client(&self) -> DriverResult<reqwest::Client> {
        reqwest::Client::builder()
            .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(true)))
            .danger_accept_invalid_certs(self.config.insecure_tls)
            .redirect(reqwest::redirect::Policy::none())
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
        validate_https_url_ssrf(url, true)?;
        Ok(url.to_string())
    }

    async fn validated_base_url(&self) -> DriverResult<String> {
        let base = self.base_url()?;
        validate_and_resolve_https_url(&base, true).await?;
        Ok(base)
    }

    fn parse_nextid_response(body: &Value) -> DriverResult<u64> {
        let vmid = body
            .get("data")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
            .ok_or_else(|| {
                DriverError::Http("proxmox /cluster/nextid response missing numeric 'data'".into())
            })?;
        validate_proxmox_vmid(vmid)
    }

    async fn allocate_next_vmid(
        &self,
        client: &reqwest::Client,
        base: &str,
    ) -> DriverResult<u64> {
        let url = format!("{base}/cluster/nextid");
        let mut req = client.get(&url);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        match req.send().await {
            Ok(resp) => {
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(DriverError::Http(format!(
                        "proxmox /cluster/nextid failed (HTTP {status}): {body}"
                    )));
                }
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| DriverError::Http(format!("proxmox /cluster/nextid JSON: {e}")))?;
                Self::parse_nextid_response(&body)
            }
            Err(err) => {
                if cfg!(test) {
                    let fallback = self.next_vmid.fetch_add(1, Ordering::Relaxed);
                    validate_proxmox_vmid(fallback)
                } else {
                    Err(DriverError::Http(format!(
                        "proxmox /cluster/nextid unreachable: {err}"
                    )))
                }
            }
        }
    }

    fn pool_create_status_ok(status: reqwest::StatusCode, body: &str) -> Result<(), String> {
        if status.is_success() || status == reqwest::StatusCode::CONFLICT {
            return Ok(());
        }
        if status == reqwest::StatusCode::BAD_REQUEST
            && body.to_ascii_lowercase().contains("already exists")
        {
            return Ok(());
        }
        Err(format!("HTTP {}: {}", status.as_u16(), body.trim()))
    }

    async fn ensure_tenant_pool(
        &self,
        client: &reqwest::Client,
        base: &str,
        pool: &str,
    ) -> DriverResult<()> {
        validate_dns_label(pool)?;
        let url = format!("{base}/pools");
        let mut req = client.post(&url).form(&[
            ("poolid", pool),
            ("comment", "Auto-Entity tenant isolation pool"),
        ]);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox create pool '{pool}': {e}")))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Self::pool_create_status_ok(status, &body).map_err(|e| {
            DriverError::Http(format!("proxmox create pool '{pool}' failed: {e}"))
        })
    }

    fn pool_contains_vm(body: &Value, node: &str, vm_type: &str, vmid: u64) -> bool {
        let Some(members) = body.pointer("/data/members").and_then(|v| v.as_array()) else {
            return false;
        };
        members.iter().any(|m| {
            let member_vmid = m
                .get("vmid")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));
            if member_vmid != Some(vmid) {
                return false;
            }
            if let Some(m_node) = m.get("node").and_then(|v| v.as_str()) {
                if m_node != node {
                    return false;
                }
            }
            if let Some(m_type) = m.get("type").and_then(|v| v.as_str()) {
                if m_type != vm_type {
                    return false;
                }
            }
            true
        })
    }

    async fn verify_vm_in_tenant_pool(
        &self,
        client: &reqwest::Client,
        base: &str,
        pool: &str,
        node: &str,
        vm_type: &str,
        vmid: u64,
    ) -> DriverResult<()> {
        validate_dns_label(pool)?;
        let url = format!("{base}/pools/{pool}");
        let mut req = client.get(&url);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox inspect pool '{pool}': {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "proxmox pool ownership check failed for '{pool}' (HTTP {status}): {body}"
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox pool JSON: {e}")))?;
        if !Self::pool_contains_vm(&body, node, vm_type, vmid) {
            return Err(DriverError::Config(format!(
                "refusing to destroy Proxmox {vm_type}/{vmid} on '{node}': not a member of tenant pool '{pool}'"
            )));
        }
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
    ) -> DriverResult<(String, String, Option<u64>, Option<u64>)> {
        validate_dns_label(&req.name)?;
        validate_dns_label(&self.config.pool_prefix)?;

        let (node, vm_type, explicit_vmid, template_vmid) = if req.is_admin {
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
            let explicit_vmid = req.config.get("vmid").and_then(|v| v.as_u64());
            let template_vmid = req
                .image_or_template
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| req.config.get("template_vmid").and_then(|v| v.as_u64()))
                .or(self.config.template_vmid);
            (node, vm_type, explicit_vmid, template_vmid)
        } else {
            // Non-admin tenants MUST clone from a configured template_vmid; never attach/start an existing VMID.
            let tpl = self.config.template_vmid.ok_or_else(|| {
                DriverError::Config(
                    "proxmox driver requires provisioner.proxmox.template_vmid for non-admin provisioning"
                        .into(),
                )
            })?;
            // Non-admin tenants never control node, vm_type, vmid, or template_vmid.
            (
                self.config.node.clone(),
                self.config.vm_type.clone(),
                None,
                Some(tpl),
            )
        };

        validate_proxmox_node(&node)?;
        let vm_type = validate_proxmox_vm_type(&vm_type)?.to_string();
        if let Some(vmid) = explicit_vmid {
            validate_proxmox_vmid(vmid)?;
        }
        if let Some(tpl) = template_vmid {
            validate_proxmox_vmid(tpl)?;
        }

        Ok((node, vm_type, explicit_vmid, template_vmid))
    }

    fn validate_upid(upid: &str) -> DriverResult<&str> {
        let trimmed = upid.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || trimmed.contains(['/', '\\', '\r', '\n', '\0', '?', '#'])
            || trimmed.contains("..")
        {
            return Err(DriverError::Http(format!(
                "proxmox returned invalid task UPID '{trimmed}'"
            )));
        }
        Ok(trimmed)
    }

    fn parse_task_upid(body: &Value, label: &str) -> DriverResult<String> {
        let upid = body
            .get("data")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DriverError::Http(format!(
                    "proxmox {label} response missing task UPID in 'data'"
                ))
            })?;
        Self::validate_upid(upid)?;
        Ok(upid.to_string())
    }

    fn is_proxmox_already_stopped_error(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("not running") || lower.contains("already stopped")
    }

    fn build_task_url(base: &str, node: &str, upid: &str) -> DriverResult<reqwest::Url> {
        let upid = Self::validate_upid(upid)?;
        let mut url = reqwest::Url::parse(base)
            .map_err(|e| DriverError::Config(format!("invalid proxmox base URL: {e}")))?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| DriverError::Config("proxmox base URL cannot be a base".into()))?;
            segs.pop_if_empty();
            segs.extend(["nodes", node, "tasks", upid]);
        }
        Ok(url)
    }

    fn build_task_status_url(base: &str, node: &str, upid: &str) -> DriverResult<reqwest::Url> {
        let mut url = Self::build_task_url(base, node, upid)?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| DriverError::Config("proxmox base URL cannot be a base".into()))?;
            segs.push("status");
        }
        Ok(url)
    }

    #[allow(clippy::too_many_arguments)]
    async fn poll_task_until_done(
        &self,
        client: &reqwest::Client,
        base: &str,
        node: &str,
        upid: &str,
        task_label: &str,
        require_ok_exit: bool,
        initial_backoff: Duration,
        max_backoff: Duration,
        timeout: Duration,
    ) -> Result<(), TaskPollError> {
        let status_url =
            Self::build_task_status_url(base, node, upid).map_err(TaskPollError::PollFailed)?;
        let deadline = Instant::now() + timeout;
        let mut backoff = initial_backoff.max(Duration::from_millis(5));
        let max_backoff = max_backoff.max(backoff);

        loop {
            let mut req = client.get(status_url.clone());
            if let Some(auth) = self.auth_header() {
                req = req.header("Authorization", auth);
            }
            let resp = req.send().await.map_err(|e| {
                TaskPollError::PollFailed(DriverError::Http(format!(
                    "proxmox task poll '{upid}': {e}"
                )))
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(TaskPollError::PollFailed(DriverError::Http(format!(
                    "proxmox task poll '{upid}' failed (HTTP {status}): {body}"
                ))));
            }
            let body: Value = resp.json().await.map_err(|e| {
                TaskPollError::PollFailed(DriverError::Http(format!(
                    "proxmox task poll JSON: {e}"
                )))
            })?;
            let task_status = body
                .pointer("/data/status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");

            if task_status.eq_ignore_ascii_case("stopped") {
                if !require_ok_exit {
                    return Ok(());
                }
                let exitstatus = body
                    .pointer("/data/exitstatus")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if exitstatus == "OK" {
                    return Ok(());
                }
                return Err(TaskPollError::ExitedError(DriverError::Http(format!(
                    "proxmox {task_label} task '{upid}' failed with exitstatus '{exitstatus}'"
                ))));
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(TaskPollError::Timeout(DriverError::Http(format!(
                    "proxmox {task_label} task '{upid}' timed out after {:?}",
                    timeout
                ))));
            }
            let sleep_for = backoff.min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep_for).await;
            backoff = backoff.saturating_mul(2).min(max_backoff);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn abort_and_wait_task(
        &self,
        client: &reqwest::Client,
        base: &str,
        node: &str,
        upid: &str,
        initial_backoff: Duration,
        max_backoff: Duration,
        wait_timeout: Duration,
    ) {
        if let Ok(task_url) = Self::build_task_url(base, node, upid) {
            let mut abort_req = client.delete(task_url);
            if let Some(auth) = self.auth_header() {
                abort_req = abort_req.header("Authorization", auth);
            }
            match abort_req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    tracing::warn!(node, upid, "aborted Proxmox task after poll failure");
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    tracing::warn!(
                        node,
                        upid,
                        status = %status,
                        body = %body.trim(),
                        "Proxmox task abort returned non-success status"
                    );
                }
                Err(err) => {
                    tracing::warn!(node, upid, error = %err, "failed to send Proxmox task abort");
                }
            }
        }
        // Poll briefly until the aborted task finishes stopping so VM config lock is released.
        let _ = self
            .poll_task_until_done(
                client,
                base,
                node,
                upid,
                "abort",
                false,
                initial_backoff,
                max_backoff,
                wait_timeout,
            )
            .await;
    }

    fn orphan_pending_error(
        err: DriverError,
        cleanup_err: String,
        node: &str,
        vm_type: &str,
        vmid: u64,
        pool: &str,
        template_vmid: Option<u64>,
    ) -> DriverError {
        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!(node));
        metadata.insert("vm_type".into(), json!(vm_type));
        metadata.insert("vmid".into(), json!(vmid));
        metadata.insert("pool".into(), json!(pool));
        if let Some(tpl) = template_vmid {
            metadata.insert("template_vmid".into(), json!(tpl));
        }
        metadata.insert("orphan_cleanup_error".into(), json!(cleanup_err));
        DriverError::OrphanPending {
            message: format!(
                "{err}; orphan cleanup failed for {vm_type}/{vmid} on '{node}': {cleanup_err}"
            ),
            endpoint: Some(format!("pve://{node}/{vm_type}/{vmid}")),
            resource_pool: Some(pool.to_string()),
            metadata,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn delete_vm_and_poll(
        &self,
        client: &reqwest::Client,
        base: &str,
        node: &str,
        vm_type: &str,
        vmid: u64,
        poll_initial_backoff: Duration,
        poll_max_backoff: Duration,
        poll_timeout: Duration,
    ) -> DriverResult<()> {
        let del_url = format!(
            "{base}/nodes/{node}/{vm_type}/{vmid}?purge=1&destroy-unreferenced-disks=1"
        );
        let mut del_req = client.delete(&del_url);
        if let Some(auth) = self.auth_header() {
            del_req = del_req.header("Authorization", auth);
        }
        let resp = del_req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox destroy: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(DriverError::Http(format!(
                "proxmox destroy failed (HTTP {}): {}",
                status.as_u16(),
                body.trim()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox destroy JSON: {e}")))?;
        let destroy_upid = Self::parse_task_upid(&body, "destroy")?;
        self.poll_task_until_done(
            client,
            base,
            node,
            &destroy_upid,
            "destroy",
            true,
            poll_initial_backoff,
            poll_max_backoff,
            poll_timeout,
        )
        .await
        .map_err(TaskPollError::into_driver_error)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn cleanup_cloned_vm(
        &self,
        client: &reqwest::Client,
        base: &str,
        node: &str,
        vm_type: &str,
        vmid: u64,
        poll_initial_backoff: Duration,
        poll_max_backoff: Duration,
        poll_timeout: Duration,
    ) -> Result<(), String> {
        // INFRA-R5-M1: Parse and poll the async destroy UPID to completion (require_ok_exit = true)
        // before confirming orphan cleanup succeeded; if the UPID is missing or fails (e.g. VM locked),
        // return Err so provision_against_base emits DriverError::OrphanPending and retains the quota slot.
        match self
            .delete_vm_and_poll(
                client,
                base,
                node,
                vm_type,
                vmid,
                poll_initial_backoff,
                poll_max_backoff,
                poll_timeout,
            )
            .await
        {
            Ok(()) => {
                tracing::info!(node, vm_type, vmid, "cleaned up orphaned cloned Proxmox VM");
                Ok(())
            }
            Err(err) => {
                let msg = err.to_string();
                tracing::warn!(
                    node,
                    vm_type,
                    vmid,
                    error = %msg,
                    "cleanup of cloned Proxmox VM failed"
                );
                Err(msg)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision_against_base(
        &self,
        client: &reqwest::Client,
        base: &str,
        req: &ProvisionRequest,
        poll_initial_backoff: Duration,
        poll_max_backoff: Duration,
        poll_timeout: Duration,
    ) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let (node, vm_type, explicit_vmid, template_vmid) = self.resolve_provision_params(req)?;
        let pool = tenant_pool_name(&self.config.pool_prefix, &req.tenant_id);

        self.ensure_tenant_pool(client, base, &pool).await?;

        // INFRA-R3-H2 + INF-R6-M1: Serialize VMID allocation + clone submission so concurrent
        // provisions cannot allocate the same /cluster/nextid and collide on Proxmox, and hold
        // the per-VMID lock across allocation -> clone -> poll -> start/cleanup so a recycled
        // VMID can never race with an in-flight destroy.
        let (vmid, clone_upid, _vmid_guard) = {
            let _guard = self.provision_lock.lock().await;
            let vmid = match explicit_vmid {
                Some(id) => id,
                None => self.allocate_next_vmid(client, base).await?,
            };
            let vmid_guard = self.vmid_lock(vmid).lock_owned().await;

            let clone_upid = if let Some(tpl) = template_vmid {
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
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| DriverError::Http(format!("proxmox clone JSON: {e}")))?;
                let upid = body
                    .get("data")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                Some(upid)
            } else {
                None
            };
            (vmid, clone_upid, vmid_guard)
        };

        let cloned = template_vmid.is_some();
        let cleanup_timeout =
            poll_timeout.clamp(Duration::from_millis(200), PROXMOX_DESTROY_POLL_TIMEOUT);
        if let Some(upid_opt) = clone_upid {
            let poll_res = match upid_opt {
                Some(ref upid) => {
                    self.poll_task_until_done(
                        client,
                        base,
                        &node,
                        upid,
                        "clone",
                        true,
                        poll_initial_backoff,
                        poll_max_backoff,
                        poll_timeout,
                    )
                    .await
                }
                None => Err(TaskPollError::PollFailed(DriverError::Http(
                    "proxmox clone response missing task UPID in 'data'".into(),
                ))),
            };
            if let Err(poll_err) = poll_res {
                // INFRA-R5-M1: Attempt to abort the running UPID task whenever clone polling fails
                // (not only on Timeout, also on transport/5xx poll errors where the task may still run)
                // before attempting VM deletion.
                if matches!(
                    poll_err,
                    TaskPollError::Timeout(_) | TaskPollError::PollFailed(_)
                ) {
                    if let Some(ref upid) = upid_opt {
                        let abort_wait = poll_timeout
                            .clamp(Duration::from_millis(100), PROXMOX_TASK_ABORT_WAIT_TIMEOUT);
                        self.abort_and_wait_task(
                            client,
                            base,
                            &node,
                            upid,
                            poll_initial_backoff,
                            poll_max_backoff,
                            abort_wait,
                        )
                        .await;
                    }
                }
                let err = poll_err.into_driver_error();
                if let Err(cleanup_err) = self
                    .cleanup_cloned_vm(
                        client,
                        base,
                        &node,
                        &vm_type,
                        vmid,
                        poll_initial_backoff,
                        poll_max_backoff,
                        cleanup_timeout,
                    )
                    .await
                {
                    return Err(Self::orphan_pending_error(
                        err,
                        cleanup_err,
                        &node,
                        &vm_type,
                        vmid,
                        &pool,
                        template_vmid,
                    ));
                }
                return Err(err);
            }
        }

        let start_url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/start");
        let mut start_req = client.post(&start_url);
        if let Some(auth) = self.auth_header() {
            start_req = start_req.header("Authorization", auth);
        }
        let start_res: DriverResult<()> = match start_req.send().await {
            Ok(resp) if resp.status().is_success() => Ok(()),
            Ok(resp) => {
                let body = resp.text().await.unwrap_or_default();
                Err(DriverError::Http(format!("proxmox start failed: {body}")))
            }
            Err(e) => Err(DriverError::Http(format!("proxmox start: {e}"))),
        };
        if let Err(err) = start_res {
            if cloned {
                if let Err(cleanup_err) = self
                    .cleanup_cloned_vm(
                        client,
                        base,
                        &node,
                        &vm_type,
                        vmid,
                        poll_initial_backoff,
                        poll_max_backoff,
                        cleanup_timeout,
                    )
                    .await
                {
                    return Err(Self::orphan_pending_error(
                        err,
                        cleanup_err,
                        &node,
                        &vm_type,
                        vmid,
                        &pool,
                        template_vmid,
                    ));
                }
            }
            return Err(err);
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

    #[allow(clippy::too_many_arguments)]
    async fn destroy_against_base(
        &self,
        client: &reqwest::Client,
        base: &str,
        env: &ComputeEnvironment,
        poll_initial_backoff: Duration,
        poll_max_backoff: Duration,
        stop_poll_timeout: Duration,
    ) -> DriverResult<()> {
        validate_dns_label(&self.config.pool_prefix)?;
        let (node, vm_type, vmid) = Self::extract_vmid(env)?;

        // Verify VM ownership / tenant pool membership BEFORE stopping or deleting.
        let expected_pool = tenant_pool_name(&self.config.pool_prefix, &env.tenant_id);
        if let Some(ref recorded_pool) = env.resource_pool {
            if recorded_pool != &expected_pool {
                return Err(DriverError::Config(format!(
                    "refusing to destroy VM {vmid}: resource_pool '{recorded_pool}' does not match tenant pool '{expected_pool}'"
                )));
            }
        }

        // INF-R6-M1: Hold the per-VMID lock across verify -> stop -> re-verify -> delete so
        // concurrent destroys or VMID recycling via provision_against_base cannot interleave
        // across tenants.
        let _vmid_guard = self.vmid_lock(vmid).lock_owned().await;

        self.verify_vm_in_tenant_pool(client, base, &expected_pool, &node, &vm_type, vmid)
            .await?;

        // INFRA-R5-M1: Stop the VM, fail closed on transport/5xx errors (ignoring only explicit
        // "not running" / already-stopped responses), and poll the stop UPID until complete before DELETE.
        let stop_url = format!("{base}/nodes/{node}/{vm_type}/{vmid}/status/stop");
        let mut stop_req = client.post(&stop_url);
        if let Some(auth) = self.auth_header() {
            stop_req = stop_req.header("Authorization", auth);
        }
        let stop_resp = stop_req
            .send()
            .await
            .map_err(|e| DriverError::Http(format!("proxmox stop: {e}")))?;
        if stop_resp.status().is_success() {
            let body: Value = stop_resp
                .json()
                .await
                .map_err(|e| DriverError::Http(format!("proxmox stop JSON: {e}")))?;
            let stop_upid = Self::parse_task_upid(&body, "stop")?;
            match self
                .poll_task_until_done(
                    client,
                    base,
                    &node,
                    &stop_upid,
                    "stop",
                    true,
                    poll_initial_backoff,
                    poll_max_backoff,
                    stop_poll_timeout,
                )
                .await
            {
                Ok(()) => {}
                Err(TaskPollError::ExitedError(err))
                    if Self::is_proxmox_already_stopped_error(&err.to_string()) => {}
                Err(poll_err) => return Err(poll_err.into_driver_error()),
            }
        } else {
            let status = stop_resp.status();
            let body = stop_resp.text().await.unwrap_or_default();
            if !Self::is_proxmox_already_stopped_error(&body) {
                return Err(DriverError::Http(format!(
                    "proxmox stop failed (HTTP {}): {}",
                    status.as_u16(),
                    body.trim()
                )));
            }
        }

        // INF-R6-M1: Re-verify tenant pool membership immediately before issuing the
        // destructive DELETE call to close any TOCTOU window if the VMID was reassigned
        // to another tenant pool while stop was in flight.
        self.verify_vm_in_tenant_pool(client, base, &expected_pool, &node, &vm_type, vmid)
            .await?;

        // INFRA-R5-M1: Include ?purge=1&destroy-unreferenced-disks=1 and poll the destroy UPID
        // to completion before returning Ok(()).
        self.delete_vm_and_poll(
            client,
            base,
            &node,
            &vm_type,
            vmid,
            poll_initial_backoff,
            poll_max_backoff,
            stop_poll_timeout,
        )
        .await
    }
}

#[async_trait]
impl ComputeDriver for ProxmoxDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Proxmox
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let base = self.validated_base_url().await?;
        let client = self.build_client()?;
        self.provision_against_base(
            &client,
            &base,
            req,
            PROXMOX_TASK_POLL_INITIAL_BACKOFF,
            PROXMOX_TASK_POLL_MAX_BACKOFF,
            PROXMOX_TASK_POLL_TIMEOUT,
        )
        .await
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        let base = self.validated_base_url().await?;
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
        let base = self.validated_base_url().await?;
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
        validate_dns_label(&self.config.pool_prefix)?;
        let base = self.validated_base_url().await?;
        let client = self.build_client()?;
        self.destroy_against_base(
            &client,
            &base,
            env,
            PROXMOX_TASK_POLL_INITIAL_BACKOFF,
            PROXMOX_TASK_POLL_MAX_BACKOFF,
            PROXMOX_STOP_POLL_TIMEOUT,
        )
        .await
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        let base = self.validated_base_url().await?;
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
        let (node, vm_type, explicit_vmid, tpl) = drv.resolve_provision_params(&req).unwrap();
        assert_eq!(node, "pve1");
        assert_eq!(vm_type, "qemu");
        assert_eq!(explicit_vmid, None);
        assert_eq!(tpl, Some(9000));
    }

    #[test]
    fn non_admin_requires_template_vmid_and_validates_nextid_and_pool_membership() {
        let no_tpl = ProxmoxDriver::new(ProxmoxDriverConfig {
            api_url: "https://pve.lan:8006/api2/json".into(),
            node: "pve1".into(),
            template_vmid: None,
            ..Default::default()
        });
        let req = ProvisionRequest {
            env_id: "env-1".into(),
            tenant_id: "alice".into(),
            name: "alice-dev".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };
        assert!(no_tpl.resolve_provision_params(&req).is_err());

        // /cluster/nextid supports both string and numeric JSON values
        assert_eq!(
            ProxmoxDriver::parse_nextid_response(&json!({ "data": "3042" })).unwrap(),
            3042
        );
        assert_eq!(
            ProxmoxDriver::parse_nextid_response(&json!({ "data": 3043 })).unwrap(),
            3043
        );
        assert!(ProxmoxDriver::parse_nextid_response(&json!({ "data": 50 })).is_err());

        // Pool creation status validation
        assert!(ProxmoxDriver::pool_create_status_ok(reqwest::StatusCode::OK, "").is_ok());
        assert!(ProxmoxDriver::pool_create_status_ok(reqwest::StatusCode::CONFLICT, "").is_ok());
        assert!(
            ProxmoxDriver::pool_create_status_ok(
                reqwest::StatusCode::BAD_REQUEST,
                "pool 'ae-tenant-alice' already exists"
            )
            .is_ok()
        );
        assert!(
            ProxmoxDriver::pool_create_status_ok(
                reqwest::StatusCode::FORBIDDEN,
                "permission denied"
            )
            .is_err()
        );
        assert!(
            ProxmoxDriver::pool_create_status_ok(
                reqwest::StatusCode::BAD_REQUEST,
                "invalid pool id"
            )
            .is_err()
        );

        // Pool membership verification before destroy
        let pool_body = json!({
            "data": {
                "members": [
                    { "vmid": 3042, "node": "pve1", "type": "qemu" }
                ]
            }
        });
        assert!(ProxmoxDriver::pool_contains_vm(&pool_body, "pve1", "qemu", 3042));
        assert!(!ProxmoxDriver::pool_contains_vm(&pool_body, "pve1", "qemu", 3000));
        assert!(!ProxmoxDriver::pool_contains_vm(&pool_body, "pve2", "qemu", 3042));
        assert!(!ProxmoxDriver::pool_contains_vm(&pool_body, "pve1", "lxc", 3042));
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

    async fn spawn_mock_pve<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, String) -> (u16, String) + Send + Sync + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first_line = raw.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let (code, body) = h(method, target);
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{}/api2/json", addr.port()), handle)
    }

    #[tokio::test]
    async fn proxmox_serializes_clone_polls_task_before_start_and_cleans_up_on_failure() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::AtomicUsize;

        // 1. Happy path + concurrent serialization: poll returns "running" twice then "stopped/OK"
        //    and /status/start is only called AFTER task status reports "stopped".
        let next_id = Arc::new(AtomicU64::new(3100));
        let poll_counts = Arc::new(StdMutex::new(std::collections::HashMap::<String, usize>::new()));
        let events = Arc::new(StdMutex::new(Vec::<String>::new()));

        let next_id_c = next_id.clone();
        let poll_counts_c = poll_counts.clone();
        let events_c = events.clone();

        let (base, server_handle) = spawn_mock_pve(move |method, target| {
            events_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                // Only advance nextid when clone commits; return current value here
                let cur = next_id_c.load(Ordering::SeqCst);
                return (200, format!(r#"{{"data":"{cur}"}}"#));
            }
            if method == "POST" && target.ends_with("/clone") {
                let claimed = next_id_c.fetch_add(1, Ordering::SeqCst);
                let upid = format!("UPID:pve1:0001:0002:0003:qmclone:{claimed}:root@pam:");
                return (200, format!(r#"{{"data":"{upid}"}}"#));
            }
            if method == "GET" && target.contains("/tasks/") && target.ends_with("/status") {
                let mut counts = poll_counts_c.lock().unwrap();
                let c = counts.entry(target.clone()).or_insert(0);
                *c += 1;
                if *c < 2 {
                    return (200, r#"{"data":{"status":"running"}}"#.into());
                }
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            if method == "POST" && target.ends_with("/status/start") {
                return (200, r#"{"data":"UPID:start"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let drv = Arc::new(sample_driver());
        let plain_client = reqwest::Client::new();
        let req1 = ProvisionRequest {
            env_id: "env-a".into(),
            tenant_id: "alice".into(),
            name: "vm-a".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };
        let req2 = ProvisionRequest {
            env_id: "env-b".into(),
            tenant_id: "alice".into(),
            name: "vm-b".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };

        let (res1, res2) = tokio::join!(
            drv.provision_against_base(
                &plain_client,
                &base,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            ),
            drv.provision_against_base(
                &plain_client,
                &base,
                &req2,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
        );
        let env1 = res1.unwrap();
        let env2 = res2.unwrap();
        // Serialized allocation guarantees two distinct VMIDs (3100 and 3101)
        let vmid1 = env1.metadata["vmid"].as_u64().unwrap();
        let vmid2 = env2.metadata["vmid"].as_u64().unwrap();
        assert_ne!(vmid1, vmid2);
        assert!(matches!((vmid1, vmid2), (3100, 3101) | (3101, 3100)));

        // Verify polling happened before /status/start for each VM
        let log = events.lock().unwrap().clone();
        for vmid in [3100u64, 3101u64] {
            let poll_idx = log
                .iter()
                .rposition(|e| e.contains(&format!("qmclone%3A{vmid}")) || e.contains(&format!("qmclone:{vmid}")))
                .expect("expected task poll log");
            let start_idx = log
                .iter()
                .position(|e| e == &format!("POST /api2/json/nodes/pve1/qemu/{vmid}/status/start"))
                .expect("expected start log");
            assert!(poll_idx < start_idx, "poll must finish before start");
        }
        server_handle.abort();

        // 2. Clone task error -> triggers DELETE ?purge=1&destroy-unreferenced-disks=1 and skips start
        let deleted_on_poll_err = Arc::new(AtomicUsize::new(0));
        let started_on_poll_err = Arc::new(AtomicUsize::new(0));
        let del_c = deleted_on_poll_err.clone();
        let st_c = started_on_poll_err.clone();
        let (base2, h2) = spawn_mock_pve(move |method, target| {
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3200"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3200:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") {
                if target.contains("qmclone") {
                    return (
                        200,
                        r#"{"data":{"status":"stopped","exitstatus":"disk full"}}"#.into(),
                    );
                }
                return (
                    200,
                    r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into(),
                );
            }
            if method == "POST" && target.ends_with("/status/start") {
                st_c.fetch_add(1, Ordering::SeqCst);
                return (200, r#"{"data":"ok"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3200?purge=1&destroy-unreferenced-disks=1"
            {
                del_c.fetch_add(1, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:del"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let err = drv
            .provision_against_base(
                &plain_client,
                &base2,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("disk full"));
        assert_eq!(started_on_poll_err.load(Ordering::SeqCst), 0);
        assert_eq!(deleted_on_poll_err.load(Ordering::SeqCst), 1);
        h2.abort();

        // 3. /status/start fails after successful clone -> triggers DELETE ?purge=1&destroy-unreferenced-disks=1
        let deleted_on_start_err = Arc::new(AtomicUsize::new(0));
        let del_s = deleted_on_start_err.clone();
        let (base3, h3) = spawn_mock_pve(move |method, target| {
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3300"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3300:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") {
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            if method == "POST" && target.ends_with("/status/start") {
                return (500, r#"{"data":"start error"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3300?purge=1&destroy-unreferenced-disks=1"
            {
                del_s.fetch_add(1, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:del"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let err = drv
            .provision_against_base(
                &plain_client,
                &base3,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("start failed"));
        assert_eq!(deleted_on_start_err.load(Ordering::SeqCst), 1);
        h3.abort();
    }

    #[tokio::test]
    async fn proxmox_timeout_aborts_task_reports_orphan_on_cleanup_failure_and_destroy_polls_stop_upid() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::AtomicBool;

        let drv = sample_driver();
        let plain_client = reqwest::Client::new();
        let req1 = ProvisionRequest {
            env_id: "env-timeout".into(),
            tenant_id: "alice".into(),
            name: "vm-timeout".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };

        // 1. Clone timeout -> DELETE /nodes/pve1/tasks/{upid}, wait until stopped, then cleanup DELETE VM.
        //    When cleanup DELETE returns 500 (still locked), driver returns DriverError::OrphanPending!
        let aborted = Arc::new(AtomicBool::new(false));
        let events = Arc::new(StdMutex::new(Vec::<String>::new()));
        let aborted_c = aborted.clone();
        let events_c = events.clone();

        let (base1, h1) = spawn_mock_pve(move |method, target| {
            events_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3400"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3400:root@pam:"}"#.into());
            }
            if method == "DELETE" && target.contains("/tasks/") && !target.ends_with("/status") {
                aborted_c.store(true, Ordering::SeqCst);
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") && target.ends_with("/status") {
                if aborted_c.load(Ordering::SeqCst) {
                    return (
                        200,
                        r#"{"data":{"status":"stopped","exitstatus":"TASK ERROR: received interrupt"}}"#
                            .into(),
                    );
                }
                return (200, r#"{"data":{"status":"running"}}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3400?purge=1&destroy-unreferenced-disks=1"
            {
                return (500, r#"{"data":"VM 3400 is locked (clone)"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let err = drv
            .provision_against_base(
                &plain_client,
                &base1,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(15),
                Duration::from_millis(40),
            )
            .await
            .unwrap_err();
        match err {
            DriverError::OrphanPending {
                message,
                endpoint,
                resource_pool,
                metadata,
            } => {
                assert!(message.contains("timed out"), "unexpected message: {message}");
                assert!(message.contains("orphan cleanup failed"), "unexpected message: {message}");
                assert_eq!(endpoint.as_deref(), Some("pve://pve1/qemu/3400"));
                assert_eq!(
                    resource_pool.as_deref(),
                    Some(tenant_pool_name("ae-tenant", "alice").as_str())
                );
                assert_eq!(metadata.get("vmid").and_then(|v| v.as_u64()), Some(3400));
            }
            other => panic!("expected DriverError::OrphanPending, got {other:?}"),
        }

        let log = events.lock().unwrap().clone();
        let abort_idx = log
            .iter()
            .position(|e| e.starts_with("DELETE ") && e.contains("/tasks/") && !e.ends_with("/status"))
            .expect("expected DELETE /tasks/{upid} abort request");
        let post_abort_poll_idx = log
            .iter()
            .rposition(|e| e.starts_with("GET ") && e.contains("/tasks/") && e.ends_with("/status"))
            .expect("expected post-abort task status poll");
        let cleanup_idx = log
            .iter()
            .position(|e| {
                e == "DELETE /api2/json/nodes/pve1/qemu/3400?purge=1&destroy-unreferenced-disks=1"
            })
            .expect("expected VM cleanup DELETE request");
        assert!(abort_idx < post_abort_poll_idx);
        assert!(post_abort_poll_idx < cleanup_idx);
        h1.abort();

        // 2. ProxmoxDriver::destroy polls returned stop UPID AND destroy UPID (?purge=1&destroy-unreferenced-disks=1)
        let destroy_events = Arc::new(StdMutex::new(Vec::<String>::new()));
        let stop_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let destroy_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let destroy_events_c = destroy_events.clone();
        let stop_polls_c = stop_polls.clone();
        let destroy_polls_c = destroy_polls.clone();
        let expected_pool = tenant_pool_name("ae-tenant", "alice");
        let expected_pool_c = expected_pool.clone();

        let (base2, h2) = spawn_mock_pve(move |method, target| {
            destroy_events_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "GET" && target == format!("/api2/json/pools/{expected_pool_c}") {
                return (
                    200,
                    r#"{"data":{"members":[{"vmid":3400,"node":"pve1","type":"qemu"}]}}"#.into(),
                );
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3400/status/stop" {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmstop:3400:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") && target.ends_with("/status") {
                if target.contains("qmstop") {
                    let n = stop_polls_c.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        return (200, r#"{"data":{"status":"running"}}"#.into());
                    }
                    return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
                }
                if target.contains("qmdestroy") {
                    let n = destroy_polls_c.fetch_add(1, Ordering::SeqCst);
                    if n < 1 {
                        return (200, r#"{"data":{"status":"running"}}"#.into());
                    }
                    return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
                }
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3400?purge=1&destroy-unreferenced-disks=1"
            {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3400:root@pam:"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!("pve1"));
        metadata.insert("vm_type".into(), json!("qemu"));
        metadata.insert("vmid".into(), json!(3400));
        let env = ComputeEnvironment {
            id: "env-destroy".into(),
            tenant_id: "alice".into(),
            name: "vm-destroy".into(),
            driver: DriverKind::Proxmox,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3400".into()),
            resource_pool: Some(expected_pool),
            metadata,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        drv.destroy_against_base(
            &plain_client,
            &base2,
            &env,
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let dlog = destroy_events.lock().unwrap().clone();
        let stop_idx = dlog
            .iter()
            .position(|e| e == "POST /api2/json/nodes/pve1/qemu/3400/status/stop")
            .expect("expected stop POST");
        let last_stop_poll_idx = dlog
            .iter()
            .rposition(|e| e.starts_with("GET ") && e.contains("qmstop") && e.ends_with("/status"))
            .expect("expected stop UPID poll");
        let delete_idx = dlog
            .iter()
            .position(|e| {
                e == "DELETE /api2/json/nodes/pve1/qemu/3400?purge=1&destroy-unreferenced-disks=1"
            })
            .expect("expected VM DELETE with purge=1&destroy-unreferenced-disks=1");
        let last_destroy_poll_idx = dlog
            .iter()
            .rposition(|e| {
                e.starts_with("GET ") && e.contains("qmdestroy") && e.ends_with("/status")
            })
            .expect("expected destroy UPID poll");
        assert!(stop_idx < last_stop_poll_idx);
        assert!(last_stop_poll_idx < delete_idx);
        assert!(delete_idx < last_destroy_poll_idx);
        assert_eq!(stop_polls.load(Ordering::SeqCst), 3);
        assert_eq!(destroy_polls.load(Ordering::SeqCst), 2);
        h2.abort();
    }

    #[tokio::test]
    async fn r5_m1_cleanup_async_destroy_failure_yields_orphan_poll_5xx_aborts_and_destroy_fails_closed() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::AtomicBool;

        let drv = sample_driver();
        let plain_client = reqwest::Client::new();
        let req1 = ProvisionRequest {
            env_id: "env-r5".into(),
            tenant_id: "alice".into(),
            name: "vm-r5".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };

        // 1. Clone poll fails with HTTP 500 -> MUST abort clone UPID before cleanup DELETE.
        //    Then cleanup DELETE returns HTTP 200 with destroy UPID, whose async poll fails with
        //    exitstatus "VM 3500 is locked" -> provision_against_base MUST return OrphanPending!
        let events1 = Arc::new(StdMutex::new(Vec::<String>::new()));
        let aborted1 = Arc::new(AtomicBool::new(false));
        let events1_c = events1.clone();
        let aborted1_c = aborted1.clone();

        let (base1, h1) = spawn_mock_pve(move |method, target| {
            events1_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3500"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3500:root@pam:"}"#.into());
            }
            if method == "DELETE" && target.contains("/tasks/") && !target.ends_with("/status") {
                aborted1_c.store(true, Ordering::SeqCst);
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target.contains("qmclone") && target.ends_with("/status") {
                if aborted1_c.load(Ordering::SeqCst) {
                    return (
                        200,
                        r#"{"data":{"status":"stopped","exitstatus":"TASK ERROR: aborted"}}"#.into(),
                    );
                }
                return (500, r#"{"data":"temporary proxmox 500 during poll"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3500?purge=1&destroy-unreferenced-disks=1"
            {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3500:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("qmdestroy") && target.ends_with("/status") {
                return (
                    200,
                    r#"{"data":{"status":"stopped","exitstatus":"VM 3500 is locked (clone)"}}"#
                        .into(),
                );
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let err = drv
            .provision_against_base(
                &plain_client,
                &base1,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        match err {
            DriverError::OrphanPending {
                message,
                endpoint,
                metadata,
                ..
            } => {
                assert!(
                    message.contains("VM 3500 is locked"),
                    "expected async destroy UPID lock error in OrphanPending message: {message}"
                );
                assert_eq!(endpoint.as_deref(), Some("pve://pve1/qemu/3500"));
                assert_eq!(metadata.get("vmid").and_then(|v| v.as_u64()), Some(3500));
            }
            other => panic!("expected DriverError::OrphanPending, got {other:?}"),
        }

        let log1 = events1.lock().unwrap().clone();
        let abort_idx = log1
            .iter()
            .position(|e| e.starts_with("DELETE ") && e.contains("/tasks/") && !e.ends_with("/status"))
            .expect("expected DELETE /tasks/{upid} abort on 5xx clone poll error");
        let cleanup_del_idx = log1
            .iter()
            .position(|e| {
                e == "DELETE /api2/json/nodes/pve1/qemu/3500?purge=1&destroy-unreferenced-disks=1"
            })
            .expect("expected cleanup VM DELETE");
        let destroy_poll_idx = log1
            .iter()
            .position(|e| e.starts_with("GET ") && e.contains("qmdestroy") && e.ends_with("/status"))
            .expect("expected async destroy UPID poll");
        assert!(abort_idx < cleanup_del_idx);
        assert!(cleanup_del_idx < destroy_poll_idx);
        h1.abort();

        // 2. Cleanup DELETE returns 200 with missing UPID (`{"data": null}`) -> OrphanPending!
        let (base2, h2) = spawn_mock_pve(move |method, target| {
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3501"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3501:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("qmclone") && target.ends_with("/status") {
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            if method == "POST" && target.ends_with("/status/start") {
                return (500, r#"{"data":"start failed"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3501?purge=1&destroy-unreferenced-disks=1"
            {
                return (200, r#"{"data":null}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let err2 = drv
            .provision_against_base(
                &plain_client,
                &base2,
                &req1,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err2, DriverError::OrphanPending { ref message, .. } if message.contains("missing task UPID")),
            "expected OrphanPending on missing destroy UPID, got {err2:?}"
        );
        h2.abort();

        // 3. destroy_against_base fails closed on POST /status/stop 500 error (must NOT issue DELETE),
        //    ignores explicit "not running" stop error, and fails closed when destroy UPID fails.
        let expected_pool = tenant_pool_name("ae-tenant", "alice");
        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!("pve1"));
        metadata.insert("vm_type".into(), json!("qemu"));
        metadata.insert("vmid".into(), json!(3502));
        let env = ComputeEnvironment {
            id: "env-r5-destroy".into(),
            tenant_id: "alice".into(),
            name: "vm-r5-destroy".into(),
            driver: DriverKind::Proxmox,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3502".into()),
            resource_pool: Some(expected_pool.clone()),
            metadata,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let delete_called_on_stop_500 = Arc::new(AtomicBool::new(false));
        let del_flag = delete_called_on_stop_500.clone();
        let pool_c = expected_pool.clone();
        let (base3, h3) = spawn_mock_pve(move |method, target| {
            if method == "GET" && target == format!("/api2/json/pools/{pool_c}") {
                return (
                    200,
                    r#"{"data":{"members":[{"vmid":3502,"node":"pve1","type":"qemu"}]}}"#.into(),
                );
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3502/status/stop" {
                return (500, r#"{"data":"VM 3502 is locked (backup)"}"#.into());
            }
            if method == "DELETE" {
                del_flag.store(true, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3502:root@pam:"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let stop_err = drv
            .destroy_against_base(
                &plain_client,
                &base3,
                &env,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(stop_err.to_string().contains("locked"));
        assert!(
            !delete_called_on_stop_500.load(Ordering::SeqCst),
            "DELETE must not be called when POST /status/stop fails with non-already-stopped 500"
        );
        h3.abort();

        // Explicit "not running" from POST /status/stop proceeds to DELETE and polls destroy UPID;
        // destroy UPID failure still fails closed.
        let pool_c2 = expected_pool.clone();
        let (base4, h4) = spawn_mock_pve(move |method, target| {
            if method == "GET" && target == format!("/api2/json/pools/{pool_c2}") {
                return (
                    200,
                    r#"{"data":{"members":[{"vmid":3502,"node":"pve1","type":"qemu"}]}}"#.into(),
                );
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3502/status/stop" {
                return (500, r#"{"data":"VM 3502 not running"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3502?purge=1&destroy-unreferenced-disks=1"
            {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3502:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("qmdestroy") && target.ends_with("/status") {
                return (
                    200,
                    r#"{"data":{"status":"stopped","exitstatus":"TASK ERROR: storage timeout"}}"#
                        .into(),
                );
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let destroy_err = drv
            .destroy_against_base(
                &plain_client,
                &base4,
                &env,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(
            destroy_err.to_string().contains("storage timeout"),
            "expected destroy UPID failure to propagate, got: {destroy_err}"
        );
        h4.abort();
    }

    #[tokio::test]
    async fn r6_m1_destroy_re_verifies_pool_before_delete_and_serializes_per_vmid() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let drv = Arc::new(sample_driver());
        let plain_client = reqwest::Client::new();
        let alice_pool = tenant_pool_name("ae-tenant", "alice");

        // 1. Re-verification immediately before DELETE aborts if VMID was reassigned to
        //    another tenant pool while /status/stop was running.
        let pool_checks = Arc::new(AtomicUsize::new(0));
        let delete_called = Arc::new(AtomicBool::new(false));
        let events = Arc::new(StdMutex::new(Vec::<String>::new()));

        let pool_checks_c = pool_checks.clone();
        let delete_called_c = delete_called.clone();
        let events_c = events.clone();
        let alice_pool_c = alice_pool.clone();

        let (base1, h1) = spawn_mock_pve(move |method, target| {
            events_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "GET" && target == format!("/api2/json/pools/{alice_pool_c}") {
                let n = pool_checks_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Initial pre-stop check: VMID 3600 belongs to alice.
                    return (
                        200,
                        r#"{"data":{"members":[{"vmid":3600,"node":"pve1","type":"qemu"}]}}"#.into(),
                    );
                }
                // Pre-DELETE re-verification: VMID 3600 was reassigned to another tenant pool!
                return (200, r#"{"data":{"members":[]}}"#.into());
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3600/status/stop" {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmstop:3600:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("qmstop") && target.ends_with("/status") {
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3600?purge=1&destroy-unreferenced-disks=1"
            {
                delete_called_c.store(true, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3600:root@pam:"}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!("pve1"));
        metadata.insert("vm_type".into(), json!("qemu"));
        metadata.insert("vmid".into(), json!(3600));
        let env = ComputeEnvironment {
            id: "env-r6-reassigned".into(),
            tenant_id: "alice".into(),
            name: "vm-r6-reassigned".into(),
            driver: DriverKind::Proxmox,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3600".into()),
            resource_pool: Some(alice_pool.clone()),
            metadata,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let err = drv
            .destroy_against_base(
                &plain_client,
                &base1,
                &env,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, DriverError::Config(ref msg) if msg.contains("not a member of tenant pool")),
            "expected Config pool-mismatch error on pre-DELETE re-verification, got: {err:?}"
        );
        assert_eq!(
            pool_checks.load(Ordering::SeqCst),
            2,
            "expected pool membership to be checked both before stop and immediately before DELETE"
        );
        assert!(
            !delete_called.load(Ordering::SeqCst),
            "DELETE must NOT be called when pre-DELETE pool re-verification fails"
        );

        let log = events.lock().unwrap().clone();
        let pool_path = format!("GET /api2/json/pools/{alice_pool}");
        let first_pool_idx = log.iter().position(|e| e == &pool_path).unwrap();
        let stop_idx = log
            .iter()
            .position(|e| e == "POST /api2/json/nodes/pve1/qemu/3600/status/stop")
            .unwrap();
        let second_pool_idx = log.iter().rposition(|e| e == &pool_path).unwrap();
        assert!(first_pool_idx < stop_idx);
        assert!(stop_idx < second_pool_idx);
        h1.abort();

        // 2. Per-VMID mutex serializes concurrent destroy calls on the same VMID so
        //    the second destroy cannot race past verification and purge a recycled VMID.
        let in_alice_pool = Arc::new(AtomicBool::new(true));
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));

        let in_alice_pool_c = in_alice_pool.clone();
        let stop_calls_c = stop_calls.clone();
        let delete_calls_c = delete_calls.clone();
        let alice_pool_c2 = alice_pool.clone();

        let (base2, h2) = spawn_mock_pve(move |method, target| {
            if method == "GET" && target == format!("/api2/json/pools/{alice_pool_c2}") {
                if in_alice_pool_c.load(Ordering::SeqCst) {
                    return (
                        200,
                        r#"{"data":{"members":[{"vmid":3601,"node":"pve1","type":"qemu"}]}}"#.into(),
                    );
                }
                return (200, r#"{"data":{"members":[]}}"#.into());
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3601/status/stop" {
                stop_calls_c.fetch_add(1, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmstop:3601:root@pam:"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3601?purge=1&destroy-unreferenced-disks=1"
            {
                delete_calls_c.fetch_add(1, Ordering::SeqCst);
                in_alice_pool_c.store(false, Ordering::SeqCst);
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3601:root@pam:"}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") && target.ends_with("/status") {
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let mut metadata2 = BTreeMap::new();
        metadata2.insert("node".into(), json!("pve1"));
        metadata2.insert("vm_type".into(), json!("qemu"));
        metadata2.insert("vmid".into(), json!(3601));
        let env2 = ComputeEnvironment {
            id: "env-r6-concurrent".into(),
            tenant_id: "alice".into(),
            name: "vm-r6-concurrent".into(),
            driver: DriverKind::Proxmox,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3601".into()),
            resource_pool: Some(alice_pool),
            metadata: metadata2,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let (r1, r2) = tokio::join!(
            drv.destroy_against_base(
                &plain_client,
                &base2,
                &env2,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            ),
            drv.destroy_against_base(
                &plain_client,
                &base2,
                &env2,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
        );
        // Exactly one destroy succeeds and the serialized duplicate aborts on pool verification.
        assert!(
            (r1.is_ok() && r2.is_err()) || (r1.is_err() && r2.is_ok()),
            "expected exactly one Ok and one Err, got r1={r1:?}, r2={r2:?}"
        );
        let failed = r1.err().or_else(|| r2.err()).unwrap();
        assert!(
            matches!(failed, DriverError::Config(ref msg) if msg.contains("not a member of tenant pool")),
            "expected pool membership error for serialized duplicate destroy, got: {failed:?}"
        );
        assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
        h2.abort();

        // 3. Per-VMID mutex also coordinates destroy_against_base (Tenant A) and
        //    provision_against_base (Tenant B recycling the same VMID) so Bob's clone
        //    cannot execute while Alice's destroy is still in flight.
        let stop_reached = Arc::new(tokio::sync::Notify::new());
        let events3 = Arc::new(StdMutex::new(Vec::<String>::new()));
        let stop_polls3 = Arc::new(AtomicUsize::new(0));
        let destroy_polls3 = Arc::new(AtomicUsize::new(0));

        let stop_reached_c = stop_reached.clone();
        let events3_c = events3.clone();
        let stop_polls3_c = stop_polls3.clone();
        let destroy_polls3_c = destroy_polls3.clone();
        let alice_pool_c3 = tenant_pool_name("ae-tenant", "alice");

        let (base3, h3) = spawn_mock_pve(move |method, target| {
            events3_c.lock().unwrap().push(format!("{method} {target}"));
            if method == "GET" && target == format!("/api2/json/pools/{alice_pool_c3}") {
                return (
                    200,
                    r#"{"data":{"members":[{"vmid":3602,"node":"pve1","type":"qemu"}]}}"#.into(),
                );
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3602/status/stop" {
                stop_reached_c.notify_one();
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmstop:3602:root@pam:"}"#.into());
            }
            if method == "DELETE"
                && target == "/api2/json/nodes/pve1/qemu/3602?purge=1&destroy-unreferenced-disks=1"
            {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmdestroy:3602:root@pam:"}"#.into());
            }
            if method == "POST" && target == "/api2/json/pools" {
                return (200, r#"{"data":null}"#.into());
            }
            if method == "GET" && target == "/api2/json/cluster/nextid" {
                return (200, r#"{"data":"3602"}"#.into());
            }
            if method == "POST" && target.ends_with("/clone") {
                return (200, r#"{"data":"UPID:pve1:0:0:0:qmclone:3602:root@pam:"}"#.into());
            }
            if method == "POST" && target == "/api2/json/nodes/pve1/qemu/3602/status/start" {
                return (200, r#"{"data":"UPID:start"}"#.into());
            }
            if method == "GET" && target.contains("/tasks/") && target.ends_with("/status") {
                if target.contains("qmstop") {
                    if stop_polls3_c.fetch_add(1, Ordering::SeqCst) < 2 {
                        return (200, r#"{"data":{"status":"running"}}"#.into());
                    }
                    return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
                }
                if target.contains("qmdestroy") {
                    if destroy_polls3_c.fetch_add(1, Ordering::SeqCst) < 1 {
                        return (200, r#"{"data":{"status":"running"}}"#.into());
                    }
                    return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
                }
                return (200, r#"{"data":{"status":"stopped","exitstatus":"OK"}}"#.into());
            }
            (404, r#"{"data":null}"#.into())
        })
        .await;

        let mut metadata3 = BTreeMap::new();
        metadata3.insert("node".into(), json!("pve1"));
        metadata3.insert("vm_type".into(), json!("qemu"));
        metadata3.insert("vmid".into(), json!(3602));
        let alice_env3 = ComputeEnvironment {
            id: "env-r6-recycle-alice".into(),
            tenant_id: "alice".into(),
            name: "vm-r6-alice".into(),
            driver: DriverKind::Proxmox,
            allocation_mode: SessionAllocationMode::VmPerTenant,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3602".into()),
            resource_pool: Some(tenant_pool_name("ae-tenant", "alice")),
            metadata: metadata3,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let bob_req = ProvisionRequest {
            env_id: "env-r6-recycle-bob".into(),
            tenant_id: "bob".into(),
            name: "vm-r6-bob".into(),
            allocation_mode: SessionAllocationMode::VmPerTenant,
            image_or_template: None,
            config: json!({}),
            is_admin: false,
        };

        let drv_a = drv.clone();
        let client_a = plain_client.clone();
        let base3_a = base3.clone();
        let stop_fut = stop_reached.notified();
        let alice_destroy = tokio::spawn(async move {
            drv_a
                .destroy_against_base(
                    &client_a,
                    &base3_a,
                    &alice_env3,
                    Duration::from_millis(10),
                    Duration::from_millis(20),
                    Duration::from_secs(5),
                )
                .await
        });
        stop_fut.await;

        // While Alice's destroy is still in flight, Bob provisions and Proxmox returns recycled VMID 3602.
        let bob_env = drv
            .provision_against_base(
                &plain_client,
                &base3,
                &bob_req,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        alice_destroy.await.unwrap().unwrap();
        assert_eq!(bob_env.metadata["vmid"].as_u64(), Some(3602));

        let log3 = events3.lock().unwrap().clone();
        let last_destroy_poll_idx = log3
            .iter()
            .rposition(|e| {
                e.starts_with("GET ") && e.contains("qmdestroy") && e.ends_with("/status")
            })
            .expect("expected Alice destroy UPID poll");
        let bob_clone_idx = log3
            .iter()
            .position(|e| e.starts_with("POST ") && e.ends_with("/clone"))
            .expect("expected Bob clone POST");
        assert!(
            last_destroy_poll_idx < bob_clone_idx,
            "Bob's clone into recycled VMID 3602 must wait until Alice's destroy completes; events={log3:?}"
        );
        h3.abort();
    }
}
