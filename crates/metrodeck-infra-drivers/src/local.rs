use std::collections::BTreeMap;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, LocalDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::{ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name};

/// Local host compute driver managing workspaces, optional `tmux` sessions, or `lock-ai` endpoints.
pub struct LocalDriver {
    config: LocalDriverConfig,
    http: reqwest::Client,
}

impl LocalDriver {
    pub fn new(config: LocalDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, http }
    }

    async fn probe_lockai(&self, endpoint: &str) -> bool {
        let url = format!("{}/health", endpoint.trim_end_matches('/'));
        self.http
            .get(&url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    fn tmux_session_name(env_id: &str) -> String {
        format!("ae-{}", env_id.chars().take(24).collect::<String>())
    }
}

#[async_trait]
impl ComputeDriver for LocalDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Local
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = Utc::now();
        let pool = tenant_pool_name("ae-tenant", &req.tenant_id);
        let mut metadata: BTreeMap<String, Value> = BTreeMap::new();
        metadata.insert("pool".into(), json!(pool));

        if let Some(root) = &self.config.workspace_root {
            let env_dir = std::path::Path::new(root)
                .join(&pool)
                .join(&req.env_id);
            if let Err(err) = tokio::fs::create_dir_all(&env_dir).await {
                tracing::warn!(path = %env_dir.display(), error = %err, "failed to create local env dir");
            } else {
                metadata.insert("workspace_dir".into(), json!(env_dir.to_string_lossy()));
            }
        }

        let use_tmux = req
            .config
            .get("use_tmux")
            .and_then(|v| v.as_bool())
            .unwrap_or(self.config.use_tmux);
        if use_tmux {
            let session = Self::tmux_session_name(&req.env_id);
            let out = Command::new("tmux")
                .args(["new-session", "-d", "-s", &session])
                .output()
                .await
                .map_err(|e| DriverError::Command(format!("tmux new-session: {e}")))?;
            if !out.status.success() {
                return Err(DriverError::Command(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            metadata.insert("tmux_session".into(), json!(session));
        }

        let endpoint = req
            .config
            .get("lockai_endpoint")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| self.config.lockai_endpoint.clone())
            .or_else(|| Some("local://host".to_string()));

        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::Local,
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
        if let Some(unit) = &self.config.systemd_unit {
            let out = Command::new("systemctl")
                .args(["start", unit])
                .output()
                .await
                .map_err(|e| DriverError::Command(format!("systemctl start {unit}: {e}")))?;
            if !out.status.success() {
                return Err(DriverError::Command(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Running;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        if let Some(unit) = &self.config.systemd_unit {
            let out = Command::new("systemctl")
                .args(["stop", unit])
                .output()
                .await
                .map_err(|e| DriverError::Command(format!("systemctl stop {unit}: {e}")))?;
            if !out.status.success() {
                return Err(DriverError::Command(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
        }
        let mut updated = env.clone();
        updated.status = EnvironmentStatus::Stopped;
        updated.updated_at = Utc::now();
        Ok(updated)
    }

    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()> {
        if let Some(session) = env.metadata.get("tmux_session").and_then(|v| v.as_str()) {
            let _ = Command::new("tmux")
                .args(["kill-session", "-t", session])
                .output()
                .await;
        }
        Ok(())
    }

    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        if let Some(session) = env.metadata.get("tmux_session").and_then(|v| v.as_str()) {
            let ok = Command::new("tmux")
                .args(["has-session", "-t", session])
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);
            return Ok(if ok {
                EnvironmentStatus::Running
            } else {
                EnvironmentStatus::Stopped
            });
        }
        if let Some(ep) = env.endpoint.as_deref() {
            if ep.starts_with("http://") || ep.starts_with("https://") {
                return Ok(if self.probe_lockai(ep).await {
                    EnvironmentStatus::Running
                } else {
                    EnvironmentStatus::Stopped
                });
            }
        }
        Ok(env.status)
    }
}
