use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use metrodeck_infra_drivers::{
    DriverError, DriverRegistry, ProvisionRequest, validate_digitalocean_api_url,
    validate_dns_label, validate_docker_runtime, validate_https_url_ssrf,
    validate_loopback_http_url, validate_proxmox_node, validate_proxmox_vm_type,
    validate_proxmox_vmid, validate_ssh_target, validate_systemd_unit,
};
use metrodeck_infra_protocol::{
    ComputeEnvironment, CreateEnvironmentRequest, CreateSessionRequest, EnvironmentStatus,
    HostTelemetrySnapshot, INFRA_PROTOCOL_VERSION, InfraAuthMode, InfraConfig, InfraInfo,
    InfraSession, PowerAction, PowerActionRequest, PowerActionResult, SessionAllocationMode,
    UpdateRequest, UpdateResponse,
};
use metrodeck_infra_telemetry::{
    evaluate_power_policy, read_hostname, validate_ups_name, validate_upsc_bin,
};
use axum::extract::{Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::stream::{self, Stream};
use serde_json::{Value, json};
use tokio::process::Command;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::auth::{AuthenticatedTenant, RequireAdmin, authenticate_request};
use crate::config::{is_loopback_bind, save_config_atomic};
use crate::state::{CachedEndpoints, InfraAppState};
use crate::updater::{validate_github_repo, validate_https_url};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REDACTED_SECRET: &str = "[REDACTED]";
const ENDPOINTS_CACHE_TTL: Duration = Duration::from_secs(60);
const ENDPOINT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SESSIONS_PER_TENANT: usize = 32;
const MAX_SSE_STREAMS_PER_TENANT: usize = 8;
const MAX_SESSION_NAME_BYTES: usize = 256;
const MAX_SESSION_COMMAND_BYTES: usize = 4096;
const MAX_ENV_NAME_BYTES: usize = 128;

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

fn extract_url_origin(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https" | "tauri") {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    match url.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}").to_ascii_lowercase()),
        None => Some(format!("{scheme}://{host}").to_ascii_lowercase()),
    }
}

fn validate_cors_origin_entry(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return Err(format!("invalid CORS origin '{trimmed}': must not be empty or end with '/'"));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("invalid CORS origin '{trimmed}': {e}"))?;
    if !matches!(url.scheme(), "http" | "https" | "tauri") {
        return Err(format!(
            "invalid CORS origin '{trimmed}': scheme must be http, https, or tauri"
        ));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return Err(format!(
            "invalid CORS origin '{trimmed}': must contain only scheme, host, and optional port"
        ));
    }
    extract_url_origin(trimmed)
        .ok_or_else(|| format!("invalid CORS origin '{trimmed}': missing host"))
}

pub(crate) fn is_allowed_cors_origin(
    origin: &str,
    public_url: Option<&str>,
    allowed_cors_origins: &[String],
) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return false;
    }

    let scheme = url.scheme();
    let Some(host_raw) = url.host_str() else {
        return false;
    };
    let host = host_raw.to_ascii_lowercase();

    // 1. Explicit Tauri desktop/mobile origins only
    if scheme == "tauri" && host == "localhost" && url.port().is_none() {
        return true;
    }
    if matches!(scheme, "http" | "https") && host == "tauri.localhost" && url.port().is_none() {
        return true;
    }

    let Some(req_origin) = extract_url_origin(trimmed) else {
        return false;
    };

    // 2. Configured live public_url origin
    if let Some(pub_origin) = public_url.and_then(extract_url_origin) {
        if req_origin == pub_origin {
            return true;
        }
    }

    // 3. Explicitly configured allowed_cors_origins
    for configured in allowed_cors_origins {
        if let Ok(allowed_origin) = validate_cors_origin_entry(configured) {
            if req_origin == allowed_origin {
                return true;
            }
        }
    }

    false
}

fn build_cors_layer(state: &InfraAppState) -> CorsLayer {
    let config_arc = state.config.clone();

    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin: &HeaderValue, _req| {
            let Ok(origin_str) = origin.to_str() else {
                return false;
            };
            // Always consult live config (no stale initial_public_url fallback when public_url is cleared).
            let Ok(cfg) = config_arc.try_read() else {
                return false;
            };
            is_allowed_cors_origin(
                origin_str,
                cfg.public_url.as_deref(),
                &cfg.allowed_cors_origins,
            )
        }))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
}

fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return None;
    }

    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let host = trimmed[..=close].to_ascii_lowercase();
        let rest = &trimmed[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((host, Some(port)));
    }

    if let Some((host, port_str)) = trimmed.split_once(':') {
        if host.is_empty()
            || port_str.is_empty()
            || port_str.contains(':')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        Some((host.to_ascii_lowercase(), Some(port)))
    } else {
        Some((trimmed.to_ascii_lowercase(), None))
    }
}

pub(crate) fn is_allowed_host_header(raw: &str, public_url: Option<&str>) -> bool {
    let Some((host, port)) = parse_host_header(raw) else {
        return false;
    };

    if matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }

    if let Some(pub_raw) = public_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(pub_url) = reqwest::Url::parse(pub_raw) {
            if let Some(pub_host) = pub_url.host_str() {
                if host == pub_host.to_ascii_lowercase() {
                    let port_matches = match pub_url.port() {
                        Some(explicit_port) => port == Some(explicit_port),
                        None => port.is_none() || port == pub_url.port_or_known_default(),
                    };
                    if port_matches {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// INFRA-R3-H1: Reject DNS-rebinding requests with unexpected `Host` headers when `auth.mode == Disabled`
/// or the server is bound to loopback without a matching configured `public_url`.
async fn host_validation_middleware(
    State(state): State<InfraAppState>,
    req: Request,
    next: Next,
) -> Response {
    let (enforce, public_url) = {
        let cfg = state.config.read().await;
        let is_loopback = state
            .bound_addr
            .map(|a| a.ip().is_loopback())
            .unwrap_or_else(|| is_loopback_bind(&cfg.bind));
        let enforce = cfg.auth.mode == InfraAuthMode::Disabled || is_loopback;
        (enforce, cfg.public_url.clone())
    };

    if enforce {
        let mut host_headers = req.headers().get_all(header::HOST).iter();
        let first_host = host_headers.next();
        if host_headers.next().is_some() {
            return ApiError::forbidden("forbidden: multiple Host headers").into_response();
        }
        if let Some(host_val) = first_host {
            let Ok(host_str) = host_val.to_str() else {
                return ApiError::forbidden("forbidden: invalid Host header encoding")
                    .into_response();
            };
            if !is_allowed_host_header(host_str, public_url.as_deref()) {
                return ApiError::forbidden(format!(
                    "forbidden: Host header '{host_str}' is not allowed"
                ))
                .into_response();
            }
        } else if let Some(authority) = req.uri().authority() {
            if !is_allowed_host_header(authority.as_str(), public_url.as_deref()) {
                return ApiError::forbidden(format!(
                    "forbidden: authority '{}' is not allowed",
                    authority.as_str()
                ))
                .into_response();
            }
        } else {
            // INFRA-R4-L1: Fail closed when host enforcement is active and neither Host nor authority is present.
            return ApiError::forbidden("forbidden: missing Host header").into_response();
        }
    }

    next.run(req).await
}

pub fn build_router(state: InfraAppState) -> Router {
    let cors = build_cors_layer(&state);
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
        .with_state(state.clone())
        .layer(cors)
        .layer(middleware::from_fn_with_state(
            state,
            host_validation_middleware,
        ))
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

async fn get_cached_endpoints(
    state: &InfraAppState,
    bind: &str,
    public_url: Option<&str>,
) -> Vec<metrodeck_infra_protocol::InfraEndpointCandidate> {
    {
        let cache = state.endpoints_cache.read().await;
        if let Some(entry) = cache.as_ref() {
            if entry.fetched_at.elapsed() < ENDPOINTS_CACHE_TTL
                && entry.bind == bind
                && entry.public_url.as_deref() == public_url
            {
                return entry.endpoints.clone();
            }
        }
    }

    // INFRA-R3-M4: Singleflight mutex prevents concurrent /infra/v1/info requests from
    // spawning redundant tailscale/hostname subprocesses on cache miss.
    let _singleflight = state.endpoints_refresh_lock.lock().await;
    {
        let cache = state.endpoints_cache.read().await;
        if let Some(entry) = cache.as_ref() {
            if entry.fetched_at.elapsed() < ENDPOINTS_CACHE_TTL
                && entry.bind == bind
                && entry.public_url.as_deref() == public_url
            {
                return entry.endpoints.clone();
            }
        }
    }

    let endpoints = detect_infra_endpoints(bind, public_url).await;

    *state.endpoints_cache.write().await = Some(CachedEndpoints {
        fetched_at: Instant::now(),
        bind: bind.to_string(),
        public_url: public_url.map(String::from),
        endpoints: endpoints.clone(),
    });

    endpoints
}

async fn info(State(state): State<InfraAppState>, parts: Parts) -> Json<InfraInfo> {
    let cfg = state.config.read().await.clone();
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

    // INFRA-R3-M4: When auth is enabled and the caller is unauthenticated, redact internal
    // endpoints, hostname, drivers, OS/arch, and update details — returning only minimal
    // login discovery metadata.
    let is_authenticated = if cfg.auth.mode == InfraAuthMode::Disabled {
        true
    } else {
        authenticate_request(&parts, &state).await.is_ok()
    };

    if !is_authenticated {
        return Json(InfraInfo {
            infra_id: cfg.infra_id,
            name: cfg.name,
            kind: cfg.kind,
            auth_mode: cfg.auth.mode,
            oidc_issuer,
            oidc_client_id,
            auth_providers,
            version: String::new(),
            protocol_version: INFRA_PROTOCOL_VERSION.to_string(),
            auto_update_enabled: false,
            allow_client_ping_update: false,
            update_channel: String::new(),
            drivers: Vec::new(),
            allocation_modes: Vec::new(),
            endpoints: Vec::new(),
            hostname: String::new(),
            os: String::new(),
            arch: String::new(),
        });
    }

    let endpoints = get_cached_endpoints(&state, &cfg.bind, cfg.public_url.as_deref()).await;

    Json(InfraInfo {
        infra_id: cfg.infra_id,
        name: cfg.name,
        kind: cfg.kind,
        auth_mode: cfg.auth.mode,
        oidc_issuer,
        oidc_client_id,
        auth_providers,
        version: VERSION.to_string(),
        protocol_version: INFRA_PROTOCOL_VERSION.to_string(),
        auto_update_enabled: cfg.update_policy.auto_update,
        allow_client_ping_update: cfg.update_policy.allow_client_ping_update,
        update_channel: cfg.update_policy.channel,
        drivers: cfg.provisioner.enabled_drivers(),
        allocation_modes: vec![
            SessionAllocationMode::SharedHost,
            SessionAllocationMode::VmPerTenant,
            SessionAllocationMode::VmPerSession,
        ],
        endpoints,
        hostname: read_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    })
}

async fn run_endpoint_probe_command(program: &str, args: &[&str]) -> Option<std::process::Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    tokio::time::timeout(ENDPOINT_PROBE_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()
}

async fn detect_infra_endpoints(
    bind: &str,
    public_url: Option<&str>,
) -> Vec<metrodeck_infra_protocol::InfraEndpointCandidate> {
    let port = bind.rsplit(':').next().unwrap_or("8430");
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // 1. Tailscale MagicDNS & 100.x Tailnet IP (zero open ports)
    if let Some(output) = run_endpoint_probe_command("tailscale", &["status", "--json"]).await {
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
    if let Some(output) = run_endpoint_probe_command("hostname", &["-I"]).await {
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
    let snap = state.get_or_collect_telemetry().await;
    Json(snap)
}

fn is_admin_only_event(event_type: &str) -> bool {
    matches!(event_type, "power.action" | "infra.update" | "config.updated")
}

struct SseStreamGuard {
    counts: Arc<StdMutex<HashMap<String, usize>>>,
    tenant_id: String,
}

impl Drop for SseStreamGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(count) = map.get_mut(&self.tenant_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.tenant_id);
                }
            }
        }
    }
}

async fn events_sse(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    // INFRA-R3-M6: Enforce per-tenant concurrent SSE stream cap.
    let stream_guard = {
        let mut map = state
            .active_sse_streams
            .lock()
            .map_err(|_| ApiError::internal("SSE stream tracker lock poisoned"))?;
        let count = map.entry(ctx.tenant_id.clone()).or_insert(0);
        if *count >= MAX_SSE_STREAMS_PER_TENANT {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "too many concurrent SSE streams for tenant (max {MAX_SSE_STREAMS_PER_TENANT})"
                ),
            ));
        }
        *count += 1;
        SseStreamGuard {
            counts: state.active_sse_streams.clone(),
            tenant_id: ctx.tenant_id.clone(),
        }
    };

    let exp_deadline = ctx.exp.map(|exp_unix| {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let remaining_secs = (exp_unix - now_unix).max(0) as u64;
        tokio::time::Instant::now() + Duration::from_secs(remaining_secs)
    });
    let rx = state.events_tx.subscribe();
    let config_rx = state.config_version_tx.subscribe();
    let stream = stream::unfold(
        (rx, config_rx, ctx, exp_deadline, stream_guard),
        |(mut rx, mut config_rx, ctx, deadline, guard)| async move {
            loop {
                if let Some(dl) = deadline {
                    if tokio::time::Instant::now() >= dl {
                        return None;
                    }
                }
                let recv_res = match deadline {
                    Some(dl) => {
                        tokio::select! {
                            biased;
                            _ = config_rx.changed() => return None, // Terminate SSE on config/auth change
                            res = tokio::time::timeout_at(dl, rx.recv()) => match res {
                                Ok(r) => r,
                                Err(_) => return None, // Close SSE stream immediately upon JWT/OAuth expiry
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            _ = config_rx.changed() => return None, // Terminate SSE on config/auth change
                            r = rx.recv() => r,
                        }
                    }
                };
                let ev = match recv_res {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                };
                // Never deliver admin operational events to non-admin tenants.
                if !ctx.is_admin && is_admin_only_event(&ev.event_type) {
                    continue;
                }
                // Enforce tenant isolation on SSE stream in OIDC mode for non-admins.
                if let Some(ref ev_tenant) = ev.tenant_id {
                    if ctx.auth_mode == InfraAuthMode::Oidc
                        && !ctx.is_admin
                        && ev_tenant != &ctx.tenant_id
                    {
                        continue;
                    }
                }
                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                let sse_event = Event::default()
                    .id(ev.id)
                    .event(ev.event_type)
                    .data(data);
                return Some((
                    Ok::<Event, Infallible>(sse_event),
                    (rx, config_rx, ctx, deadline, guard),
                ));
            }
        },
    );

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

fn redact_config(mut cfg: InfraConfig) -> InfraConfig {
    if cfg
        .auth
        .pairing_token
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        cfg.auth.pairing_token = Some(REDACTED_SECRET.to_string());
    }
    if let Some(ref mut oidc) = cfg.auth.oidc {
        if oidc
            .hs256_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            oidc.hs256_secret = Some(REDACTED_SECRET.to_string());
        }
        if oidc
            .github_client_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            oidc.github_client_secret = Some(REDACTED_SECRET.to_string());
        }
    }
    cfg
}

fn validate_env_var_name_with_prefixes(
    field: &str,
    name: &str,
    allowed_prefixes: &[&str],
) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("{field} must be 1..=128 characters"));
    }
    if !allowed_prefixes
        .iter()
        .any(|p| trimmed.starts_with(p) && trimmed.len() > p.len())
    {
        return Err(format!(
            "{field} '{trimmed}' must start with one of: {}",
            allowed_prefixes.join(", ")
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(format!(
            "{field} '{trimmed}' must contain only uppercase ASCII letters, digits, and '_'"
        ));
    }
    Ok(())
}

fn validate_wol_broadcast(raw: &str) -> Result<SocketAddrV4, String> {
    let trimmed = raw.trim();
    let addr: SocketAddrV4 = trimmed.parse().map_err(|e| {
        format!("power_policy.wol_broadcast '{trimmed}' must be a valid IPv4 host:port: {e}")
    })?;
    if addr.port() == 0 {
        return Err("power_policy.wol_broadcast port must be 1..=65535".into());
    }
    let ip = *addr.ip();
    if ip.is_broadcast() || ip.is_private() {
        Ok(addr)
    } else {
        Err(format!(
            "power_policy.wol_broadcast IP '{ip}' must be 255.255.255.255 or a private LAN IPv4 address"
        ))
    }
}

fn validate_config(cfg: &InfraConfig) -> Result<(), String> {
    if cfg.infra_id.trim().is_empty() {
        return Err("infra_id must not be empty".into());
    }
    if cfg.bind.trim().is_empty() {
        return Err("bind must not be empty".into());
    }
    if cfg.bind.trim().parse::<SocketAddr>().is_err() {
        return Err(format!(
            "bind '{}' must be a valid SocketAddr (e.g. 127.0.0.1:8430 or [::1]:8430)",
            cfg.bind.trim()
        ));
    }
    if cfg.auth.mode == InfraAuthMode::Disabled && !is_loopback_bind(&cfg.bind) {
        return Err(format!(
            "cannot set bind '{}' while auth.mode is disabled; use loopback bind or enable pairing_token/oidc",
            cfg.bind
        ));
    }

    if let Some(pub_u) = cfg
        .public_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = validate_https_url_ssrf(pub_u, true).map_err(|e| format!("public_url: {e}"))?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("public_url must not contain query or fragment".into());
        }
    }

    for origin in &cfg.allowed_cors_origins {
        validate_cors_origin_entry(origin)?;
    }

    // Power policy validation
    if let Some(bcast) = cfg
        .power_policy
        .wol_broadcast
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_wol_broadcast(bcast)?;
    }

    // Monitoring validation
    validate_upsc_bin(&cfg.monitoring.upsc_bin).map_err(|e| e.to_string())?;
    if let Some(ups_name) = cfg
        .monitoring
        .nut_ups_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ups_name(ups_name).map_err(|e| e.to_string())?;
    }

    // Auth *_env validation (per-field dedicated prefixes)
    if let Some(env_name) = cfg
        .auth
        .pairing_token_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        validate_env_var_name_with_prefixes("auth.pairing_token_env", env_name, &["AE_INFRA_"])?;
    }
    if let Some(ref oidc) = cfg.auth.oidc {
        if let Some(env_name) = oidc
            .hs256_secret_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_env_var_name_with_prefixes(
                "auth.oidc.hs256_secret_env",
                env_name,
                &["AE_INFRA_"],
            )?;
        }
        if let Some(env_name) = oidc
            .github_client_secret_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_env_var_name_with_prefixes(
                "auth.oidc.github_client_secret_env",
                env_name,
                &["AE_INFRA_"],
            )?;
        }
    }

    // Provisioner validation
    if let Some(ref docker) = cfg.provisioner.docker {
        validate_docker_runtime(&docker.runtime).map_err(|e| e.to_string())?;
        validate_dns_label(&docker.network_prefix)
            .map_err(|e| format!("provisioner.docker.network_prefix: {e}"))?;
    }
    if let Some(ref local) = cfg.provisioner.local {
        if let Some(unit) = local
            .systemd_unit
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_systemd_unit(unit).map_err(|e| e.to_string())?;
        }
        if let Some(ep) = local
            .lockai_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_loopback_http_url(ep).map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref ssh) = cfg.provisioner.ssh_pool {
        if let Some(unit) = ssh
            .systemd_unit
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_systemd_unit(unit).map_err(|e| e.to_string())?;
        }
        for target in &ssh.targets {
            validate_ssh_target(target).map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref pve) = cfg.provisioner.proxmox {
        if !pve.api_url.trim().is_empty() {
            validate_https_url_ssrf(&pve.api_url, true)
                .map_err(|e| format!("provisioner.proxmox.api_url: {e}"))?;
        }
        if !pve.node.trim().is_empty() {
            validate_proxmox_node(&pve.node).map_err(|e| e.to_string())?;
        }
        if !pve.vm_type.trim().is_empty() {
            validate_proxmox_vm_type(&pve.vm_type).map_err(|e| e.to_string())?;
        }
        if let Some(tpl) = pve.template_vmid {
            validate_proxmox_vmid(tpl).map_err(|e| e.to_string())?;
        }
        if !pve.pool_prefix.trim().is_empty() {
            validate_dns_label(&pve.pool_prefix)
                .map_err(|e| format!("provisioner.proxmox.pool_prefix: {e}"))?;
        }
        if !pve.token_secret_env.trim().is_empty() {
            validate_env_var_name_with_prefixes(
                "provisioner.proxmox.token_secret_env",
                &pve.token_secret_env,
                &["PVE_", "PROXMOX_"],
            )?;
        }
    }
    if let Some(ref do_cfg) = cfg.provisioner.digitalocean {
        if !do_cfg.api_url.trim().is_empty() {
            validate_digitalocean_api_url(&do_cfg.api_url)
                .map_err(|e| format!("provisioner.digitalocean.api_url: {e}"))?;
        }
        if !do_cfg.token_env.trim().is_empty() {
            validate_env_var_name_with_prefixes(
                "provisioner.digitalocean.token_env",
                &do_cfg.token_env,
                &["DO_", "DIGITALOCEAN_"],
            )?;
        }
    }
    if let Some(ref cloud_cfg) = cfg.provisioner.cloud_vm {
        for (field, url_opt) in [
            ("provisioner.cloud_vm.provision_webhook", &cloud_cfg.provision_webhook),
            ("provisioner.cloud_vm.start_webhook", &cloud_cfg.start_webhook),
            ("provisioner.cloud_vm.stop_webhook", &cloud_cfg.stop_webhook),
            ("provisioner.cloud_vm.destroy_webhook", &cloud_cfg.destroy_webhook),
        ] {
            if let Some(url) = url_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                validate_https_url_ssrf(url, true).map_err(|e| format!("{field}: {e}"))?;
            }
        }
        if let Some(env_name) = cloud_cfg
            .token_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            validate_env_var_name_with_prefixes(
                "provisioner.cloud_vm.token_env",
                env_name,
                &["CLOUD_"],
            )?;
        }
    }

    // Update policy validation
    if !cfg.update_policy.github_repo.trim().is_empty() {
        validate_github_repo(&cfg.update_policy.github_repo)?;
    }
    if let Some(manifest) = cfg
        .update_policy
        .manifest_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        validate_https_url(manifest)?;
    }

    Ok(())
}

async fn get_config(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
) -> Json<InfraConfig> {
    let cfg = state.config.read().await.clone();
    Json(redact_config(cfg))
}

async fn put_config(
    State(state): State<InfraAppState>,
    RequireAdmin(_ctx): RequireAdmin,
    Json(mut new_cfg): Json<InfraConfig>,
) -> Result<Json<InfraConfig>, ApiError> {
    // INFRA-R3-L1: Serialize read-merge-validate-persist-apply across concurrent PUT /infra/v1/config calls.
    let _config_guard = state.config_write_lock.lock().await;
    let existing = state.config.read().await.clone();

    // INFRA-R4-L1: Only preserve pairing_token when incoming value is explicitly Some("[REDACTED]"),
    // so passing None cleanly clears the stored pairing_token.
    if new_cfg.auth.pairing_token.as_deref() == Some(REDACTED_SECRET) {
        new_cfg.auth.pairing_token = existing.auth.pairing_token.clone();
    }

    if let (Some(new_oidc), Some(old_oidc)) =
        (new_cfg.auth.oidc.as_mut(), existing.auth.oidc.as_ref())
    {
        // INFRA-R3-L1: Only preserve hs256_secret (and github_client_secret) when incoming is
        // explicitly Some("[REDACTED]"), so passing None cleanly clears the secret.
        if new_oidc.hs256_secret.as_deref() == Some(REDACTED_SECRET) {
            new_oidc.hs256_secret = old_oidc.hs256_secret.clone();
        }
        if new_oidc.github_client_secret.as_deref() == Some(REDACTED_SECRET) {
            new_oidc.github_client_secret = old_oidc.github_client_secret.clone();
        }
    }

    // INFRA-R2-H3: Reject switching to auth.mode = disabled if either the requested bind OR the
    // currently active live listener socket is non-loopback.
    if new_cfg.auth.mode == InfraAuthMode::Disabled
        && (!is_loopback_bind(&new_cfg.bind)
            || state.bound_addr.is_some_and(|a| !a.ip().is_loopback()))
    {
        return Err(ApiError::bad_request(
            "cannot switch to auth.mode = disabled while bound to a non-loopback address",
        ));
    }

    validate_config(&new_cfg).map_err(ApiError::bad_request)?;

    let cfg_path = state.config_path.clone();
    let cfg_to_save = new_cfg.clone();
    tokio::task::spawn_blocking(move || save_config_atomic(&cfg_path, &cfg_to_save))
        .await
        .map_err(|e| ApiError::internal(format!("config persistence task failed: {e}")))?
        .map_err(|e| ApiError::internal(format!("failed to persist config.toml: {e}")))?;

    let new_registry = DriverRegistry::from_config(&new_cfg.provisioner);
    *state.drivers.write().await = new_registry;
    *state.config.write().await = new_cfg.clone();
    *state.endpoints_cache.write().await = None;
    state.bump_config_version();

    state.emit_event(
        "config.updated",
        None,
        json!({ "infra_id": new_cfg.infra_id, "kind": new_cfg.kind, "auth_mode": new_cfg.auth.mode }),
    );

    Ok(Json(redact_config(new_cfg)))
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
    let target = validate_wol_broadcast(broadcast_addr)?;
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
    sock.send_to(&packet, target)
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
    if req.name.len() > MAX_ENV_NAME_BYTES {
        return Err(ApiError::bad_request(format!(
            "environment name exceeds maximum length of {MAX_ENV_NAME_BYTES} bytes"
        )));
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

    // INFRA-R2-H7: Atomically check per-tenant quota and reserve a Provisioning placeholder
    // BEFORE invoking driver.provision() so concurrent requests cannot race past max_envs_per_tenant.
    {
        let mut envs = state.environments.write().await;
        if !ctx.is_admin {
            let limit = cfg.provisioner.max_envs_per_tenant;
            let current_count = envs
                .values()
                .filter(|e| e.tenant_id == ctx.tenant_id && e.status != EnvironmentStatus::Destroyed)
                .count();
            if current_count >= limit {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("tenant environment quota exceeded (max {limit})"),
                ));
            }
        }
        let now = Utc::now();
        envs.insert(
            env_id.clone(),
            ComputeEnvironment {
                id: env_id.clone(),
                tenant_id: ctx.tenant_id.clone(),
                name: req.name.clone(),
                driver: driver_kind,
                allocation_mode,
                status: EnvironmentStatus::Provisioning,
                endpoint: None,
                resource_pool: None,
                metadata: BTreeMap::new(),
                created_at: now,
                updated_at: now,
            },
        );
    }

    let env = match driver
        .provision(&ProvisionRequest {
            env_id: env_id.clone(),
            tenant_id: ctx.tenant_id.clone(),
            name: req.name,
            allocation_mode,
            image_or_template: req.image_or_template,
            config: req.config,
            is_admin: ctx.is_admin,
        })
        .await
    {
        Ok(env) => env,
        Err(DriverError::OrphanPending {
            message,
            endpoint,
            resource_pool,
            metadata,
        }) => {
            // INFRA-R4-M1: Retain an Error entry in state.environments so a potentially
            // orphaned remote VM continues counting against tenant quota until cleaned up.
            if let Some(entry) = state.environments.write().await.get_mut(&env_id) {
                entry.status = EnvironmentStatus::Error;
                entry.endpoint = endpoint;
                entry.resource_pool = resource_pool;
                entry.metadata = metadata;
                entry.updated_at = Utc::now();
            }
            return Err(ApiError::internal(format!(
                "provision failed with pending orphan cleanup (environment '{env_id}' retained in Error state): {message}"
            )));
        }
        Err(e) => {
            // Roll back reserved placeholder on failure.
            state.environments.write().await.remove(&env_id);
            return Err(ApiError::internal(e.to_string()));
        }
    };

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

struct EnvDeletionGuard {
    deleting: Arc<StdMutex<HashSet<String>>>,
    env_id: String,
}

impl Drop for EnvDeletionGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.deleting.lock() {
            set.remove(&self.env_id);
        }
    }
}

async fn delete_environment(
    State(state): State<InfraAppState>,
    AuthenticatedTenant(ctx): AuthenticatedTenant,
    Path(env_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    // INF-R6-M1: Atomically validate ownership and claim deletion under
    // `state.environments.write().await` so concurrent DELETE requests for the
    // same `env_id` cannot invoke `driver.destroy()` more than once.
    let (existing, _delete_guard) = {
        let envs = state.environments.write().await;
        let existing = envs
            .get(&env_id)
            .cloned()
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

        if existing.status == EnvironmentStatus::Provisioning && existing.endpoint.is_none() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "environment is currently provisioning; retry once ready",
            ));
        }

        let mut deleting = state
            .deleting_envs
            .lock()
            .map_err(|_| ApiError::internal("environment deletion tracker lock poisoned"))?;
        if !deleting.insert(env_id.clone()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "environment is already being deleted",
            ));
        }

        let guard = EnvDeletionGuard {
            deleting: state.deleting_envs.clone(),
            env_id: env_id.clone(),
        };
        (existing, guard)
    };

    let driver = { state.drivers.read().await.get(existing.driver).ok() };
    if let Some(driver) = driver {
        driver
            .destroy(&existing)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }

    state.environments.write().await.remove(&env_id);
    drop(_delete_guard);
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
    if req.name.len() > MAX_SESSION_NAME_BYTES {
        return Err(ApiError::bad_request(format!(
            "session name exceeds maximum length of {MAX_SESSION_NAME_BYTES} bytes"
        )));
    }
    if req
        .command
        .as_ref()
        .is_some_and(|c| c.len() > MAX_SESSION_COMMAND_BYTES)
    {
        return Err(ApiError::bad_request(format!(
            "session command exceeds maximum length of {MAX_SESSION_COMMAND_BYTES} bytes"
        )));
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
        if state
            .deleting_envs
            .lock()
            .map_err(|_| ApiError::internal("environment deletion tracker lock poisoned"))?
            .contains(&eid)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "environment is currently being deleted",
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

    {
        let mut sessions = state.sessions.write().await;
        if !ctx.is_admin {
            let count = sessions
                .values()
                .filter(|s| s.tenant_id == ctx.tenant_id)
                .count();
            if count >= MAX_SESSIONS_PER_TENANT {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("tenant session quota exceeded (max {MAX_SESSIONS_PER_TENANT})"),
                ));
            }
        }
        sessions.insert(session.id.clone(), session.clone());
    }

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
