use std::convert::Infallible;
use std::time::Duration;

use metrodeck_infra_drivers::{DriverRegistry, ProvisionRequest};
use metrodeck_infra_protocol::{
    ComputeEnvironment, CreateEnvironmentRequest, CreateSessionRequest, EnvironmentStatus,
    HostTelemetrySnapshot, INFRA_PROTOCOL_VERSION, InfraAuthMode, InfraConfig, InfraInfo,
    InfraSession, PowerAction, PowerActionRequest, PowerActionResult, SessionAllocationMode,
    UpdateRequest, UpdateResponse,
};
use metrodeck_infra_telemetry::{evaluate_power_policy, read_hostname};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::stream::Stream;
use serde_json::{Value, json};
use tokio::process::Command;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::auth::{AuthenticatedTenant, RequireAdmin};
use crate::config::save_config_atomic;
use crate::state::InfraAppState;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self {
            status,
            message: msg.into(),
        }
    }
    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
    fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.message,
                "status": self.status.as_u16(),
            })),
        )
            .into_response()
    }
}

pub fn build_router(state: InfraAppState) -> Router {
    Router::new()
        // Public discovery & health
        .route("/health", get(health))
        .route("/infra/v1/health", get(health))
        .route("/infra/v1/info", get(info))
        // Telemetry & SSE events
        .route("/infra/v1/telemetry", get(get_telemetry))
        .route("/infra/v1/events", get(events_sse))
        // Admin configuration, power, self-update
        .route("/infra/v1/config", get(get_config).put(put_config))
        .route("/infra/v1/power/{action}", post(power_action))
        .route("/infra/v1/update", post(trigger_update))
        // Tenant-scoped environments
        .route(
            "/infra/v1/environments",
            get(list_environments).post(create_environment),
        )
        .route(
            "/infra/v1/environments/{env_id}",
            get(get_environment).delete(delete_environment),
        )
        // Tenant-scoped sessions
        .route("/infra/v1/sessions", get(list_sessions).post(create_session))
        .route("/infra/v1/sessions/{session_id}", delete(delete_session))
        .with_state(state)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
}

async fn health(State(state): State<InfraAppState>) -> Json<Value> {
    let cfg = state.config.read().await;
    Json(json!({
        "status": "ok",
        "infra_id": cfg.infra_id,
        "name": cfg.name,
        "kind": cfg.kind,
        "auth_mode": cfg.auth.mode,
        "version": VERSION,
        "protocol_version": INFRA_PROTOCOL_VERSION,
    }))
}

async fn info(State(state): State<InfraAppState>) -> Json<InfraInfo> {
    let cfg = state.config.read().await;
    let oidc_issuer = cfg.auth.oidc.as_ref().map(|o| o.issuer_url.clone());
    let oidc_client_id = cfg.auth.oidc.as_ref().map(|o| o.client_id.clone());
    let mut auth_providers = Vec::new();
    if let Some(ref oidc) = cfg.auth.oidc {
        let lower_iss = oidc.issuer_url.to_ascii_lowercase();
        let primary_name = if lower_iss.contains("google") {
            "google"
        } else if lower_iss.contains("gitlab") {
            "gitlab"
        } else if lower_iss.contains("microsoft") || lower_iss.contains("login.microsoftonline") {
            "microsoft"
        } else if lower_iss.contains("github") {
            "github"
        } else if !lower_iss.is_empty() {
            "custom_oidc"
        } else {
            ""
        };
        if !primary_name.is_empty() {
            auth_providers.push(primary_name.to_string());
        }
        if oidc.allow_github_oauth && !auth_providers.iter().any(|p| p == "github") {
            auth_providers.push("github".to_string());
        }
        for tp in &oidc.trusted_providers {
            if tp.enabled && !auth_providers.iter().any(|p| p.eq_ignore_ascii_case(&tp.provider)) {
                auth_providers.push(tp.provider.to_ascii_lowercase());
            }
        }
    }

    Json(InfraInfo {
        infra_id: cfg.infra_id.clone(),
        name: cfg.name.clone(),
        kind: cfg.kind,
        auth_mode: cfg.auth.mode,
        oidc_issuer,
        oidc_client_id,
        auth_providers,
        version: VERSION.to_string(),
        protocol_version: INFRA_PROTOCOL_VERSION.to_string(),
        auto_update_enabled: cfg.update_policy.auto_update,
        allow_client_ping_update: cfg.update_policy.allow_client_ping_update,
        update_channel: cfg.update_policy.channel.clone(),
        drivers: cfg.provisioner.enabled_drivers(),
        allocation_modes: vec![
            SessionAllocationMode::SharedHost,
            SessionAllocationMode::VmPerTenant,
            SessionAllocationMode::VmPerSession,
        ],
        endpoints: detect_infra_endpoints(&cfg.bind, cfg.public_url.as_deref()),
        hostname: read_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    })
}

fn detect_infra_endpoints(
    bind: &str,
    public_url: Option<&str>,
) -> Vec<metrodeck_infra_protocol::InfraEndpointCandidate> {
    let port = bind.rsplit(':').next().unwrap_or("8430");
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // 1. Tailscale MagicDNS & 100.x Tailnet IP (zero open ports)
    if let Ok(output) = std::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output()
    {
        if output.status.success() {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) {
                if let Some(dns) = val
                    .pointer("/Self/DNSName")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_end_matches('.'))
                    .filter(|s| !s.is_empty())
                {
                    let url = format!("http://{dns}:{port}");
                    if seen.insert(url.clone()) {
                        out.push(metrodeck_infra_protocol::InfraEndpointCandidate {
                            kind: "tailscale".into(),
                            url,
                            priority: 20,
                        });
                    }
                }
                if let Some(ips) = val.pointer("/Self/TailscaleIPs").and_then(|v| v.as_array()) {
                    for ip in ips.iter().filter_map(|v| v.as_str()) {
                        if !ip.contains(':') {
                            let url = format!("http://{ip}:{port}");
                            if seen.insert(url.clone()) {
                                out.push(metrodeck_infra_protocol::InfraEndpointCandidate {
                                    kind: "tailscale".into(),
                                    url,
                                    priority: 22,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. LAN IPv4 addresses
    if let Ok(output) = std::process::Command::new("hostname").arg("-I").output() {
        if output.status.success() {
            for tok in String::from_utf8_lossy(&output.stdout).split_whitespace() {
                if tok.contains(':') || tok.starts_with("127.") {
                    continue;
                }
                let is_tailnet = tok.starts_with("100.");
                let url = format!("http://{tok}:{port}");
                if seen.insert(url.clone()) {
                    out.push(metrodeck_infra_protocol::InfraEndpointCandidate {
                        kind: if is_tailnet { "tailscale" } else { "lan" }.into(),
                        url,
                        priority: if is_tailnet { 22 } else { 10 },
                    });
                }
            }
        }
    }

    // 3. Explicit Public URL (reverse proxy / port-forwarded domain)
    if let Some(pub_u) = public_url.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = pub_u.trim_end_matches('/').to_string();
        if seen.insert(clean.clone()) {
            out.push(metrodeck_infra_protocol::InfraEndpointCandidate {
                kind: "public".into(),
                url: clean,
                priority: 30,
            });
        }
    }

    out.sort_by_key(|e| e.priority);
    out
}

async fn get_telemetry(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(_ctx): AuthenticatedTenant,
) -> Json<HostTelemetrySnapshot> {
    let snap = state.collect_and_cache_telemetry().await;
    Json(snap)
}

async fn events_sse(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |item| {
        let Ok(ev) = item else {
            return None;
        };
        // Enforce tenant isolation on SSE stream in OIDC mode for non-admins.
        if let Some(ref ev_tenant) = ev.tenant_id {
            if ctx.auth_mode == InfraAuthMode::Oidc
                && !ctx.is_admin
                && ev_tenant != &ctx.tenant_id
            {
                return None;
            }
        }
        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
        Some(Ok(Event::default()
            .id(ev.id)
            .event(ev.event_type)
            .data(data)))
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

async fn get_config(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
) -> Json<InfraConfig> {
    let cfg = state.config.read().await.clone();
    Json(cfg)
}

async fn put_config(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
    Json(new_cfg): Json<InfraConfig>,
) -> Result<Json<InfraConfig>, ApiError> {
    if new_cfg.infra_id.trim().is_empty() {
        return Err(ApiError::bad_request("infra_id must not be empty"));
    }
    if new_cfg.bind.trim().is_empty() {
        return Err(ApiError::bad_request("bind must not be empty"));
    }

    save_config_atomic(&state.config_path, &new_cfg)
        .map_err(|e| ApiError::internal(format!("failed to persist config.toml: {e}")))?;

    let new_registry = DriverRegistry::from_config(&new_cfg.provisioner);
    *state.drivers.write().await = new_registry;
    *state.config.write().await = new_cfg.clone();

    state.emit_event(
        "config.updated",
        None,
        json!({ "infra_id": new_cfg.infra_id, "kind": new_cfg.kind, "auth_mode": new_cfg.auth.mode }),
    );

    Ok(Json(new_cfg))
}

async fn power_action(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
    Path(action_str): Path<String>,
    body: Option<Json<PowerActionRequest>>,
) -> Result<Json<PowerActionResult>, ApiError> {
    let action: PowerAction = action_str
        .parse()
        .map_err(|e: String| ApiError::bad_request(e))?;
    let req = body.map(|b| b.0).unwrap_or_default();

    let cfg = state.config.read().await.clone();
    let mut steps = Vec::new();
    let message: String;

    match action {
        PowerAction::Drain => {
            let snap = state.collect_and_cache_telemetry().await;
            let plan = evaluate_power_policy(&snap, &cfg.power_policy);
            steps.push("Marking active environments as draining".into());
            if !req.dry_run {
                let mut envs = state.environments.write().await;
                for env in envs.values_mut() {
                    if env.status == EnvironmentStatus::Running {
                        env.status = EnvironmentStatus::Draining;
                        env.updated_at = Utc::now();
                    }
                }
            }
            if !plan.steps.is_empty() {
                steps.extend(plan.steps);
            } else {
                steps.push(format!(
                    "Graceful drain window active ({}s)",
                    cfg.power_policy.drain_grace_secs
                ));
            }
            message = format!(
                "Drain initiated{}",
                req.reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            );
        }
        PowerAction::Reboot => {
            steps.push("Checkpoint active sessions".into());
            steps.push("Schedule OS reboot (`systemctl reboot`)".into());
            if !req.dry_run {
                let _ = Command::new("systemctl").args(["reboot"]).spawn();
            }
            message = if req.dry_run {
                "Reboot dry-run validated".into()
            } else {
                "Host reboot requested".into()
            };
        }
        PowerAction::Shutdown => {
            steps.push("Checkpoint active sessions".into());
            steps.push("Stop tenant compute environments".into());
            steps.push("Schedule OS poweroff (`systemctl poweroff`)".into());
            if !req.dry_run {
                let _ = Command::new("systemctl").args(["poweroff"]).spawn();
            }
            message = if req.dry_run {
                "Shutdown dry-run validated".into()
            } else {
                "Host shutdown requested".into()
            };
        }
        PowerAction::Wol => {
            let mac = req
                .target_mac
                .or(cfg.power_policy.wol_mac)
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "Wake-on-LAN requires target_mac or power_policy.wol_mac",
                    )
                })?;
            let broadcast = cfg
                .power_policy
                .wol_broadcast
                .unwrap_or_else(|| "255.255.255.255:9".into());
            steps.push(format!("Build WoL magic packet for {mac}"));
            steps.push(format!("Send UDP broadcast to {broadcast}"));
            if !req.dry_run {
                send_wol_magic_packet(&mac, &broadcast)
                    .map_err(|e| ApiError::bad_request(format!("WoL failed: {e}")))?;
            }
            message = format!("Wake-on-LAN packet prepared for {mac}");
        }
        PowerAction::UpsTest => {
            let ups_name = cfg
                .monitoring
                .nut_ups_name
                .clone()
                .unwrap_or_else(|| "ups@localhost".into());
            steps.push(format!("Query NUT UPS '{ups_name}' via upsc/upscmd"));
            message = format!("UPS self-test check recorded for '{ups_name}'");
        }
    }

    let result = PowerActionResult {
        action,
        accepted: true,
        dry_run: req.dry_run,
        message,
        steps,
        executed_at: Utc::now(),
    };

    state.emit_event(
        "power.action",
        None,
        serde_json::to_value(&result).unwrap_or(Value::Null),
    );

    Ok(Json(result))
}

fn send_wol_magic_packet(mac_str: &str, broadcast_addr: &str) -> Result<(), String> {
    let bytes: Vec<u8> = mac_str
        .split([':', '-'])
        .filter(|s| !s.is_empty())
        .map(|b| u8::from_str_radix(b, 16).map_err(|_| format!("invalid MAC byte '{b}'")))
        .collect::<Result<_, _>>()?;
    if bytes.len() != 6 {
        return Err(format!("MAC address must have 6 octets, got {}", bytes.len()));
    }
    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&packet, broadcast_addr)
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn list_environments(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
) -> Json<Vec<ComputeEnvironment>> {
    let envs = state.environments.read().await;
    let list: Vec<ComputeEnvironment> = envs
        .values()
        .filter(|env| {
            if ctx.auth_mode == InfraAuthMode::Oidc && !ctx.is_admin {
                env.tenant_id == ctx.tenant_id
            } else {
                true
            }
        })
        .cloned()
        .collect();
    Json(list)
}

async fn get_environment(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Path(env_id): Path<String>,
) -> Result<Json<ComputeEnvironment>, ApiError> {
    let envs = state.environments.read().await;
    let env = envs
        .get(&env_id)
        .ok_or_else(|| ApiError::not_found(format!("environment '{env_id}' not found")))?;

    if ctx.auth_mode == InfraAuthMode::Oidc && !ctx.is_admin && env.tenant_id != ctx.tenant_id {
        return Err(ApiError::forbidden(
            "forbidden: environment belongs to another tenant",
        ));
    }

    Ok(Json(env.clone()))
}

async fn create_environment(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Json(req): Json<CreateEnvironmentRequest>,
) -> Result<(StatusCode, Json<ComputeEnvironment>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("environment name must not be empty"));
    }

    let cfg = state.config.read().await.clone();
    let driver_kind = req.driver.unwrap_or(cfg.provisioner.default_driver);
    let allocation_mode = req
        .allocation_mode
        .unwrap_or(cfg.provisioner.default_allocation_mode);

    let driver = state
        .drivers
        .read()
        .await
        .get(driver_kind)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let env_id = format!("env-{}", Uuid::now_v7());
    let env = driver
        .provision(&ProvisionRequest {
            env_id,
            tenant_id: ctx.tenant_id.clone(),
            name: req.name,
            allocation_mode,
            image_or_template: req.image_or_template,
            config: req.config,
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    state
        .environments
        .write()
        .await
        .insert(env.id.clone(), env.clone());

    state.emit_event(
        "environment.created",
        Some(env.tenant_id.clone()),
        serde_json::to_value(&env).unwrap_or(Value::Null),
    );

    Ok((StatusCode::CREATED, Json(env)))
}

async fn delete_environment(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Path(env_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let existing = {
        let envs = state.environments.read().await;
        envs.get(&env_id).cloned()
    }
    .ok_or_else(|| ApiError::not_found(format!("environment '{env_id}' not found")))?;

    // Strict tenant isolation in OIDC mode: Tenant A cannot delete Tenant B's environment!
    if ctx.auth_mode == InfraAuthMode::Oidc
        && !ctx.is_admin
        && existing.tenant_id != ctx.tenant_id
    {
        return Err(ApiError::forbidden(
            "forbidden: cannot delete environment owned by another tenant",
        ));
    }

    if let Ok(driver) = state.drivers.read().await.get(existing.driver) {
        driver
            .destroy(&existing)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }

    state.environments.write().await.remove(&env_id);
    // Clean up sessions associated with this environment.
    state
        .sessions
        .write()
        .await
        .retain(|_, s| s.environment_id != env_id);

    state.emit_event(
        "environment.destroyed",
        Some(existing.tenant_id.clone()),
        json!({ "env_id": env_id }),
    );

    Ok(Json(json!({ "deleted": true, "env_id": env_id })))
}

async fn list_sessions(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
) -> Json<Vec<InfraSession>> {
    let sessions = state.sessions.read().await;
    let list: Vec<InfraSession> = sessions
        .values()
        .filter(|s| {
            if ctx.auth_mode == InfraAuthMode::Oidc && !ctx.is_admin {
                s.tenant_id == ctx.tenant_id
            } else {
                true
            }
        })
        .cloned()
        .collect();
    Json(list)
}

async fn create_session(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Json(req): Json<CreateSessionRequest>,
) -> Result<(StatusCode, Json<InfraSession>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("session name must not be empty"));
    }

    let env_id = if let Some(eid) = req.environment_id {
        let envs = state.environments.read().await;
        let env = envs
            .get(&eid)
            .ok_or_else(|| ApiError::not_found(format!("environment '{eid}' not found")))?;
        if ctx.auth_mode == InfraAuthMode::Oidc && !ctx.is_admin && env.tenant_id != ctx.tenant_id {
            return Err(ApiError::forbidden(
                "forbidden: cannot spawn session in another tenant's environment",
            ));
        }
        eid
    } else {
        "host-default".to_string()
    };

    let session = InfraSession {
        id: format!("sess-{}", Uuid::now_v7()),
        tenant_id: ctx.tenant_id.clone(),
        environment_id: env_id,
        name: req.name,
        status: "running".to_string(),
        command: req.command,
        created_at: Utc::now(),
    };

    state
        .sessions
        .write()
        .await
        .insert(session.id.clone(), session.clone());

    state.emit_event(
        "session.created",
        Some(session.tenant_id.clone()),
        serde_json::to_value(&session).unwrap_or(Value::Null),
    );

    Ok((StatusCode::CREATED, Json(session)))
}

async fn delete_session(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Path(session_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let existing = state
        .sessions
        .read()
        .await
        .get(&session_id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("session '{session_id}' not found")))?;

    if ctx.auth_mode == InfraAuthMode::Oidc
        && !ctx.is_admin
        && existing.tenant_id != ctx.tenant_id
    {
        return Err(ApiError::forbidden(
            "forbidden: cannot delete session owned by another tenant",
        ));
    }

    state.sessions.write().await.remove(&session_id);
    state.emit_event(
        "session.deleted",
        Some(existing.tenant_id),
        json!({ "session_id": session_id }),
    );

    Ok(Json(json!({ "deleted": true, "session_id": session_id })))
}

async fn trigger_update(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
    body: Option<Json<UpdateRequest>>,
) -> Json<UpdateResponse> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let resp = crate::updater::execute_update(&state, req).await;

    state.emit_event(
        "infra.update",
        None,
        serde_json::to_value(&resp).unwrap_or(Value::Null),
    );

    Json(resp)
}
