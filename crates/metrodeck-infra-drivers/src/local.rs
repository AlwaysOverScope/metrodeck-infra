use std::collections::BTreeMap;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, LocalDriverConfig,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name,
    validate_loopback_http_url, validate_systemd_unit,
};

/// Local host compute driver managing workspaces, optional `tmux` sessions, or `lock-ai` endpoints.
pub struct LocalDriver {
    config: LocalDriverConfig,
    http: reqwest::Client,
}

impl LocalDriver {
    pub fn new(config: LocalDriverConfig) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .expect("failed to build LocalDriver HTTP client");
        Self { config, http }
    }

    async fn probe_lockai(&self, endpoint: &str) -> bool {
        if validate_loopback_http_url(endpoint).is_err() {
            return false;
        }
        let url = format!("{}/health", endpoint.trim_end_matches('/'));
        self.http
            .get(&url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    fn tmux_session_name(env_id: &str) -> String {
        let safe: String = env_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .take(48)
            .collect();
        let digest = ring::digest::digest(&ring::digest::SHA256, env_id.as_bytes());
        let mut hash8 = String::with_capacity(8);
        for b in &digest.as_ref()[..4] {
            hash8.push_str(&format!("{b:02x}"));
        }
        format!("ae-{safe}-{hash8}")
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

        // Non-admin tenants cannot override use_tmux or lockai_endpoint.
        let use_tmux = if req.is_admin {
            req.config
                .get("use_tmux")
                .and_then(|v| v.as_bool())
                .unwrap_or(self.config.use_tmux)
        } else {
            self.config.use_tmux
        };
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

        let lockai_ep = if req.is_admin {
            req.config
                .get("lockai_endpoint")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| self.config.lockai_endpoint.clone())
        } else {
            self.config.lockai_endpoint.clone()
        };
        if let Some(ref ep) = lockai_ep {
            validate_loopback_http_url(ep)?;
        }
        let endpoint = lockai_ep.or_else(|| Some("local://host".to_string()));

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
            validate_systemd_unit(unit)?;
            let out = Command::new("systemctl")
                .args(["start", "--", unit])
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
            validate_systemd_unit(unit)?;
            let out = Command::new("systemctl")
                .args(["stop", "--", unit])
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

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::SessionAllocationMode;

    #[tokio::test]
    async fn non_admin_ignores_lockai_endpoint_and_use_tmux_and_rejects_ssrf() {
        let drv = LocalDriver::new(LocalDriverConfig {
            lockai_endpoint: None,
            use_tmux: false,
            ..Default::default()
        });

        let env = drv
            .provision(&ProvisionRequest {
                env_id: "env-1".into(),
                tenant_id: "alice".into(),
                name: "box".into(),
                allocation_mode: SessionAllocationMode::SharedHost,
                image_or_template: None,
                config: json!({
                    "lockai_endpoint": "http://169.254.169.254/latest/meta-data",
                    "use_tmux": true
                }),
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(env.endpoint.as_deref(), Some("local://host"));
        assert!(!env.metadata.contains_key("tmux_session"));

        // Configured non-loopback lockai_endpoint is rejected
        let bad_drv = LocalDriver::new(LocalDriverConfig {
            lockai_endpoint: Some("http://169.254.169.254".into()),
            ..Default::default()
        });
        assert!(
            bad_drv
                .provision(&ProvisionRequest {
                    env_id: "env-2".into(),
                    tenant_id: "alice".into(),
                    name: "box".into(),
                    allocation_mode: SessionAllocationMode::SharedHost,
                    image_or_template: None,
                    config: json!({}),
                    is_admin: false,
                })
                .await
                .is_err()
        );

        // Valid loopback lockai_endpoint succeeds
        let ok_drv = LocalDriver::new(LocalDriverConfig {
            lockai_endpoint: Some("http://127.0.0.1:9000".into()),
            ..Default::default()
        });
        let ok_env = ok_drv
            .provision(&ProvisionRequest {
                env_id: "env-3".into(),
                tenant_id: "alice".into(),
                name: "box".into(),
                allocation_mode: SessionAllocationMode::SharedHost,
                image_or_template: None,
                config: json!({}),
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(ok_env.endpoint.as_deref(), Some("http://127.0.0.1:9000"));
    }

    #[test]
    fn tmux_session_name_preserves_uuidv7_entropy_without_collisions() {
        // Two UUIDv7 env_ids created within the exact same millisecond share the first 24 chars
        let a = LocalDriver::tmux_session_name("env-01960a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b");
        let b = LocalDriver::tmux_session_name("env-01960a1b-2c3d-7e4f-9f0e-1a2b3c4d5e6f");
        assert_ne!(a, b);
        assert!(a.contains("0c1d2e3f4a5b"));
        assert!(b.contains("1a2b3c4d5e6f"));

        // Punctuation-distinct IDs also remain distinct
        let c = LocalDriver::tmux_session_name("env.same.prefix");
        let d = LocalDriver::tmux_session_name("env:same:prefix");
        assert_ne!(c, d);
    }
}
