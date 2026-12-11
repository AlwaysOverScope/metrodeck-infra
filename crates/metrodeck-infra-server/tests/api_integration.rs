use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use metrodeck_infra_drivers::{
    ComputeDriver, DriverError, DriverResult, ProvisionRequest, tenant_pool_name,
};
use metrodeck_infra_protocol::{
    CloudVmDriverConfig, ComputeEnvironment, DigitalOceanDriverConfig, DockerDriverConfig,
    DriverKind, EnvironmentStatus, HostTelemetrySnapshot, InfraAuthConfig, InfraAuthMode,
    InfraConfig, InfraInfo, InfraKind, InfraOidcConfig, InfraSession, LocalDriverConfig,
    MonitoringConfig, PowerActionResult, ProxmoxDriverConfig, UpdateResponse,
};
use metrodeck_infra_server::auth::{JwtClaims, sign_hs256_jwt};
use metrodeck_infra_server::config::load_config;
use metrodeck_infra_server::{InfraAppState, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

fn future_exp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 3600
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8430");
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn disabled_mode_allows_open_access_and_persists_config() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    let mut cfg = InfraConfig::default();
    cfg.infra_id = "infra-open-1".into();
    cfg.name = "Open Homelab".into();
    cfg.kind = InfraKind::HostNode;
    cfg.auth.mode = InfraAuthMode::Disabled;
    cfg.monitoring = MonitoringConfig {
        enable_gpu: false,
        enable_ups: false,
        ..Default::default()
    };

    let state = InfraAppState::new(cfg.clone(), cfg_path.clone());
    let app = build_router(state);

    // Public discovery
    let (st, info_val) = send_json(&app, Method::GET, "/infra/v1/info", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let info: InfraInfo = serde_json::from_value(info_val).unwrap();
    assert_eq!(info.infra_id, "infra-open-1");
    assert_eq!(info.auth_mode, InfraAuthMode::Disabled);

    // Open telemetry without auth header
    let (st, tel_val) = send_json(&app, Method::GET, "/infra/v1/telemetry", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let snap: HostTelemetrySnapshot = serde_json::from_value(tel_val).unwrap();
    assert_eq!(snap.infra_id, "infra-open-1");
    assert!(snap.cpu_cores >= 1);

    // Create & list environment without auth header
    let (st, env_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        None,
        Some(json!({ "name": "shared-dev" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let env: ComputeEnvironment = serde_json::from_value(env_val).unwrap();
    assert_eq!(env.tenant_id, "shared");

    let (st, list_val) = send_json(&app, Method::GET, "/infra/v1/environments", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let envs: Vec<ComputeEnvironment> = serde_json::from_value(list_val).unwrap();
    assert_eq!(envs.len(), 1);

    // Update config and verify atomic persistence on disk
    let mut updated_cfg = cfg.clone();
    updated_cfg.name = "Open Homelab Updated".into();
    updated_cfg.monitoring.poll_interval_secs = 12;

    let (st, saved_val) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        None,
        Some(serde_json::to_value(&updated_cfg).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let saved: InfraConfig = serde_json::from_value(saved_val).unwrap();
    assert_eq!(saved.name, "Open Homelab Updated");

    // Reload from disk to confirm atomic TOML persistence
    let reloaded = load_config(&cfg_path).unwrap();
    assert_eq!(reloaded.name, "Open Homelab Updated");
    assert_eq!(reloaded.monitoring.poll_interval_secs, 12);

    // Power action (dry_run) & update check
    let (st, pwr_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/power/drain",
        None,
        Some(json!({ "dry_run": true, "reason": "test" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pwr: PowerActionResult = serde_json::from_value(pwr_val).unwrap();
    assert!(pwr.accepted);
    assert!(pwr.dry_run);

    let (st, upd_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/update",
        None,
        Some(json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let upd: UpdateResponse = serde_json::from_value(upd_val).unwrap();
    assert!(upd.rollback_supported);
}

#[tokio::test]
async fn pairing_token_mode_enforces_bearer_token() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = InfraConfig::default();
    cfg.infra_id = "infra-token-1".into();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("pair-super-secret-token".into()),
        pairing_token_env: None,
        oidc: None,
    };
    cfg.monitoring.enable_gpu = false;
    cfg.monitoring.enable_ups = false;

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    // Public endpoints work without token
    let (st, _) = send_json(&app, Method::GET, "/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(&app, Method::GET, "/infra/v1/info", None, None).await;
    assert_eq!(st, StatusCode::OK);

    // Missing token -> 401
    let (st, _) = send_json(&app, Method::GET, "/infra/v1/telemetry", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Wrong token -> 401
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/infra/v1/config",
        Some("wrong-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Valid token -> 200
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/infra/v1/telemetry",
        Some("pair-super-secret-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, env_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some("pair-super-secret-token"),
        Some(json!({ "name": "owner-box" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let env: ComputeEnvironment = serde_json::from_value(env_val).unwrap();
    assert_eq!(env.tenant_id, "owner");
}

#[tokio::test]
async fn oidc_mode_enforces_strict_multi_tenant_isolation_and_admin_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "test-oidc-hs256-signing-secret-32bytes";
    let issuer = "https://auth.homelab.local/application/o/ae-infra";

    let mut cfg = InfraConfig::default();
    cfg.infra_id = "infra-pve-cp".into();
    cfg.kind = InfraKind::ControlPlane;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "ae-infra".into(),
            audience: Some("ae-infra-api".into()),
            admin_groups: vec!["infra-admins".into()],
            allowed_subjects: vec!["tenant-alice".into(), "tenant-bob".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };
    cfg.monitoring.enable_gpu = false;
    cfg.monitoring.enable_ups = false;

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    let token_a = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-alice".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("ae-infra-api")),
            exp: Some(future_exp()),
            nbf: None,
            email: Some("alice@example.com".into()),
            email_verified: Some(true),
            groups: vec!["developers".into()],
            roles: vec![],
        },
        secret,
    );

    let token_b = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-bob".into(),
            iss: Some(issuer.into()),
            aud: Some(json!(["ae-infra-api", "other"])),
            exp: Some(future_exp()),
            nbf: None,
            email: Some("bob@example.com".into()),
            email_verified: Some(true),
            groups: vec!["developers".into()],
            roles: vec![],
        },
        secret,
    );

    let token_admin = sign_hs256_jwt(
        &JwtClaims {
            sub: "admin-ops".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("ae-infra-api")),
            exp: Some(future_exp()),
            nbf: None,
            email: Some("ops@example.com".into()),
            email_verified: Some(true),
            groups: vec!["infra-admins".into()],
            roles: vec![],
        },
        secret,
    );

    let expired_token = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-alice".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("ae-infra-api")),
            exp: Some(1000),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    // Unauthenticated & expired tokens are rejected with 401
    let (st, _) = send_json(&app, Method::GET, "/infra/v1/environments", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/infra/v1/environments",
        Some(&expired_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Tenant A provisions environment A1
    let (st, env_a_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&token_a),
        Some(json!({ "name": "alice-vm" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let env_a: ComputeEnvironment = serde_json::from_value(env_a_val).unwrap();
    assert_eq!(env_a.tenant_id, "tenant-alice");
    assert_eq!(
        env_a.resource_pool.as_deref(),
        Some(tenant_pool_name("ae-tenant", "tenant-alice").as_str())
    );

    // Tenant B provisions environment B1
    let (st, env_b_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&token_b),
        Some(json!({ "name": "bob-vm" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let env_b: ComputeEnvironment = serde_json::from_value(env_b_val).unwrap();
    assert_eq!(env_b.tenant_id, "tenant-bob");
    assert_eq!(
        env_b.resource_pool.as_deref(),
        Some(tenant_pool_name("ae-tenant", "tenant-bob").as_str())
    );

    // Tenant A lists environments -> ONLY sees alice-vm!
    let (st, list_a_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/environments",
        Some(&token_a),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_a: Vec<ComputeEnvironment> = serde_json::from_value(list_a_val).unwrap();
    assert_eq!(list_a.len(), 1);
    assert_eq!(list_a[0].id, env_a.id);

    // Tenant B lists environments -> ONLY sees bob-vm!
    let (st, list_b_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/environments",
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_b: Vec<ComputeEnvironment> = serde_json::from_value(list_b_val).unwrap();
    assert_eq!(list_b.len(), 1);
    assert_eq!(list_b[0].id, env_b.id);

    // Tenant A CANNOT view or delete Tenant B's environment!
    let (st, _) = send_json(
        &app,
        Method::GET,
        &format!("/infra/v1/environments/{}", env_b.id),
        Some(&token_a),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/infra/v1/environments/{}", env_b.id),
        Some(&token_a),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Tenant sessions are equally isolated
    let (st, sess_b_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&token_b),
        Some(json!({ "name": "bob-session", "environment_id": env_b.id })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sess_b: InfraSession = serde_json::from_value(sess_b_val).unwrap();

    // Tenant A cannot spawn a session inside Tenant B's environment
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&token_a),
        Some(json!({ "name": "hijack", "environment_id": env_b.id })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Tenant A cannot delete Tenant B's session
    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/infra/v1/sessions/{}", sess_b.id),
        Some(&token_a),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-admin Tenant A is blocked from admin endpoints (config, power, update)
    let (st, _) = send_json(&app, Method::GET, "/infra/v1/config", Some(&token_a), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/power/drain",
        Some(&token_a),
        Some(json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/update",
        Some(&token_a),
        Some(json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin group member CAN inspect config, power actions, and all environments
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/infra/v1/config",
        Some(&token_admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, all_envs_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/environments",
        Some(&token_admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let all_envs: Vec<ComputeEnvironment> = serde_json::from_value(all_envs_val).unwrap();
    assert_eq!(all_envs.len(), 2);

    // Tenant B CAN delete its own environment
    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/infra/v1/environments/{}", env_b.id),
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn cors_restricts_origins_and_default_bind_is_loopback() {
    let cfg_default = InfraConfig::default();
    assert_eq!(cfg_default.bind, "127.0.0.1:8430");

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = InfraConfig::default();
    cfg.public_url = Some("https://infra.example.org/api".into());
    cfg.allowed_cors_origins = vec!["https://my-console.tail9999.ts.net".into()];
    let state = InfraAppState::new(cfg.clone(), dir.path().join("config.toml"));
    let app = build_router(state);

    for allowed in [
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
        "https://infra.example.org",
        "https://my-console.tail9999.ts.net",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(header::HOST, "127.0.0.1:8430")
            .header(header::ORIGIN, allowed)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some(allowed),
            "expected origin {allowed} to be allowed"
        );
    }

    // Wildcard localhost:* / 127.0.0.1:* / *.ts.net and arbitrary origins MUST be rejected by default
    for disallowed in [
        "http://localhost:5173",
        "http://127.0.0.1:8430",
        "https://other-host.tail9999.ts.net",
        "https://evil.example.com",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(header::HOST, "127.0.0.1:8430")
            .header(header::ORIGIN, disallowed)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "expected origin {disallowed} to be rejected by default"
        );
    }

    // Clearing public_url immediately revokes CORS for the previous public_url (no stale fallback)
    let mut cleared_cfg = cfg.clone();
    cleared_cfg.public_url = None;
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        None,
        Some(serde_json::to_value(&cleared_cfg).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let stale_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8430")
        .header(header::ORIGIN, "https://infra.example.org")
        .body(Body::empty())
        .unwrap();
    let stale_resp = app.clone().oneshot(stale_req).await.unwrap();
    assert!(
        stale_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "clearing public_url must not fall back to stale initial_public_url"
    );

    // Non-browser caller without Origin passes normally
    let no_origin_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8430")
        .body(Body::empty())
        .unwrap();
    let no_origin_resp = app.clone().oneshot(no_origin_req).await.unwrap();
    assert_eq!(no_origin_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn disabled_mode_blocks_cross_origin_and_cross_site_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = InfraConfig::default(); // auth.mode = Disabled, bind = 127.0.0.1:8430
    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    // Mutating requests from disallowed browser Origin are blocked with 403
    for evil_origin in [
        "https://evil.example",
        "http://localhost:5173",
        "https://attacker.tail1234.ts.net",
        "null",
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/infra/v1/environments")
            .header(header::HOST, "127.0.0.1:8430")
            .header(header::ORIGIN, evil_origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "name": "driveby" }).to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected Origin '{evil_origin}' mutation to be rejected in Disabled mode"
        );
    }

    // Sec-Fetch-Site: cross-site without an explicitly allowed Origin is blocked with 403
    let csrf_req = Request::builder()
        .method(Method::POST)
        .uri("/infra/v1/environments")
        .header(header::HOST, "127.0.0.1:8430")
        .header("sec-fetch-site", "cross-site")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "csrf-driveby" }).to_string()))
        .unwrap();
    let csrf_resp = app.clone().oneshot(csrf_req).await.unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);

    // Explicitly allowed Tauri Origin succeeds
    let tauri_req = Request::builder()
        .method(Method::POST)
        .uri("/infra/v1/environments")
        .header(header::HOST, "127.0.0.1:8430")
        .header(header::ORIGIN, "tauri://localhost")
        .header("sec-fetch-site", "cross-site")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "tauri-ok" }).to_string()))
        .unwrap();
    let tauri_resp = app.clone().oneshot(tauri_req).await.unwrap();
    assert_eq!(tauri_resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn config_redacts_preserves_secrets_and_validates_dangerous_fields() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut cfg = InfraConfig::default();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("real-pairing-secret".into()),
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: "https://auth.local".into(),
            client_id: "cid".into(),
            hs256_secret: Some("real-hs256-secret".into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, cfg_path.clone());
    let app = build_router(state);

    // GET /infra/v1/config redacts secrets
    let (st, got_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let got: InfraConfig = serde_json::from_value(got_val).unwrap();
    assert_eq!(got.auth.pairing_token.as_deref(), Some("[REDACTED]"));
    assert_eq!(
        got.auth.oidc.as_ref().unwrap().hs256_secret.as_deref(),
        Some("[REDACTED]")
    );

    // PUT /infra/v1/config with "[REDACTED]" preserves real secrets on disk and in memory
    let mut roundtrip = got.clone();
    roundtrip.name = "Renamed Secure Node".into();
    let (st, put_val) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&roundtrip).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let put_resp: InfraConfig = serde_json::from_value(put_val).unwrap();
    assert_eq!(put_resp.auth.pairing_token.as_deref(), Some("[REDACTED]"));

    let disk_cfg = load_config(&cfg_path).unwrap();
    assert_eq!(
        disk_cfg.auth.pairing_token.as_deref(),
        Some("real-pairing-secret")
    );
    assert_eq!(
        disk_cfg.auth.oidc.as_ref().unwrap().hs256_secret.as_deref(),
        Some("real-hs256-secret")
    );

    // Reject disallowed upsc_bin
    let mut bad_upsc = got.clone();
    bad_upsc.monitoring.upsc_bin = "/bin/sh".into();
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_upsc).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject disallowed docker runtime
    let mut bad_docker = got.clone();
    bad_docker.provisioner.docker = Some(DockerDriverConfig {
        runtime: "/usr/bin/python3".into(),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_docker).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject invalid systemd_unit
    let mut bad_unit = got.clone();
    bad_unit.provisioner.local = Some(LocalDriverConfig {
        systemd_unit: Some("foo.service; rm -rf /".into()),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_unit).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject unsafe *_env prefix (host secret exfiltration & cross-field prefix confusion)
    let mut bad_env = got.clone();
    bad_env.auth.pairing_token_env = Some("AWS_SECRET_ACCESS_KEY".into());
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_env).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Cross-field prefix mismatch: pairing_token_env only allows AE_INFRA_, not PVE_
    let mut cross_env = got.clone();
    cross_env.auth.pairing_token_env = Some("PVE_API_TOKEN_SECRET".into());
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&cross_env).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject SSRF in proxmox.api_url, digitalocean.api_url, cloud_vm webhooks, public_url, wol_broadcast, docker.network_prefix
    let mut bad_pve = got.clone();
    bad_pve.provisioner.proxmox = Some(ProxmoxDriverConfig {
        api_url: "https://169.254.169.254/api2/json".into(),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_pve).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_do = got.clone();
    bad_do.provisioner.digitalocean = Some(DigitalOceanDriverConfig {
        api_url: "https://attacker.example/v2".into(),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_do).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_cloud = got.clone();
    bad_cloud.provisioner.cloud_vm = Some(CloudVmDriverConfig {
        provision_webhook: Some("https://[::ffff:169.254.169.254]/hook".into()),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_cloud).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_wol = got.clone();
    bad_wol.power_policy.wol_broadcast = Some("8.8.8.8:9".into());
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_wol).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let mut bad_net_prefix = got.clone();
    bad_net_prefix.provisioner.docker = Some(DockerDriverConfig {
        network_prefix: "--evil".into(),
        ..Default::default()
    });
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_net_prefix).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject auth.mode = disabled with non-loopback bind
    let mut bad_bind = got.clone();
    bad_bind.auth.mode = InfraAuthMode::Disabled;
    bad_bind.bind = "0.0.0.0:8430".into();
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("real-pairing-secret"),
        Some(serde_json::to_value(&bad_bind).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject untrusted caller release_url in /infra/v1/update
    let (st, upd_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/update",
        Some("real-pairing-secret"),
        Some(json!({ "release_url": "https://evil.example/trojan", "dry_run": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let upd: UpdateResponse = serde_json::from_value(upd_val).unwrap();
    assert_eq!(upd.status, "rejected");
    assert!(!upd.updated);
}

#[tokio::test]
async fn per_tenant_environment_quota_enforced_for_non_admins() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "quota-test-secret-32-bytes-long";
    let issuer = "https://auth.quota.local";

    let mut cfg = InfraConfig::default();
    cfg.provisioner.max_envs_per_tenant = 2;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "quota-client".into(),
            admin_subjects: vec!["admin-1".into()],
            allowed_subjects: vec!["tenant-1".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    let tenant_tok = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-1".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("quota-client")),
            exp: Some(future_exp()),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    for i in 0..2 {
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/infra/v1/environments",
            Some(&tenant_tok),
            Some(json!({ "name": format!("env-{i}") })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // 3rd environment exceeds quota -> 429 Too Many Requests
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&tenant_tok),
        Some(json!({ "name": "env-overflow" })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn put_config_rejects_disabled_mode_when_live_bound_addr_is_non_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = InfraConfig::default();
    cfg.bind = "0.0.0.0:8430".into();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("live-bind-secret".into()),
        pairing_token_env: None,
        oidc: None,
    };
    let state = InfraAppState::new(cfg.clone(), dir.path().join("config.toml"))
        .with_bound_addr("0.0.0.0:8430".parse().unwrap());
    let app = build_router(state);

    // Even if new_cfg.bind is changed to 127.0.0.1:8430, the live socket is still 0.0.0.0:8430,
    // so switching to auth.mode = disabled MUST be rejected!
    let mut attempt = cfg.clone();
    attempt.bind = "127.0.0.1:8430".into();
    attempt.auth.mode = InfraAuthMode::Disabled;
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("live-bind-secret"),
        Some(serde_json::to_value(&attempt).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn concurrent_env_provisioning_and_session_quotas_enforce_hard_limits() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "race-quota-test-secret-32-bytes";
    let issuer = "https://auth.race.local";

    let mut cfg = InfraConfig::default();
    cfg.provisioner.max_envs_per_tenant = 2;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "race-client".into(),
            admin_subjects: vec!["admin-1".into()],
            allowed_subjects: vec!["tenant-race".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);
    let tok = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-race".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("race-client")),
            exp: Some(future_exp()),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    // Launch 8 concurrent POST /infra/v1/environments requests against quota=2
    let futs = (0..8).map(|i| {
        let app_c = app.clone();
        let tok_c = tok.clone();
        async move {
            let (st, _) = send_json(
                &app_c,
                Method::POST,
                "/infra/v1/environments",
                Some(&tok_c),
                Some(json!({ "name": format!("race-env-{i}") })),
            )
            .await;
            st
        }
    });
    let statuses = futures_util::future::join_all(futs).await;
    let created = statuses.iter().filter(|&&s| s == StatusCode::CREATED).count();
    let limited = statuses
        .iter()
        .filter(|&&s| s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(created, 2);
    assert_eq!(limited, 6);

    // Session payload size caps
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&tok),
        Some(json!({ "name": "a".repeat(257) })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&tok),
        Some(json!({ "name": "ok", "command": "x".repeat(4097) })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Per-tenant session quota (max 32 for non-admin)
    for i in 0..32 {
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/infra/v1/sessions",
            Some(&tok),
            Some(json!({ "name": format!("sess-{i}") })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&tok),
        Some(json!({ "name": "sess-overflow" })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn sse_filters_admin_events_and_closes_when_jwt_expires() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "sse-test-secret-32-bytes-long!!";
    let issuer = "https://auth.sse.local";

    let mut cfg = InfraConfig::default();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "sse-client".into(),
            admin_subjects: vec!["admin-1".into()],
            allowed_subjects: vec!["tenant-alice".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state.clone());

    let short_exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 1;
    let tok = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-alice".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("sse-client")),
            exp: Some(short_exp),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    let req = Request::builder()
        .method(Method::GET)
        .uri("/infra/v1/events")
        .header(header::HOST, "127.0.0.1:8430")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Emit admin events, another tenant's event, and Alice's own event
    state.emit_event("power.action", None, json!({ "action": "shutdown" }));
    state.emit_event("infra.update", None, json!({ "status": "updating" }));
    state.emit_event("config.updated", None, json!({ "infra_id": "x" }));
    state.emit_event(
        "session.created",
        Some("tenant-bob".into()),
        json!({ "name": "bob-secret" }),
    );
    state.emit_event(
        "session.created",
        Some("tenant-alice".into()),
        json!({ "name": "alice-visible" }),
    );

    // Stream must terminate cleanly once the short-lived JWT expires (~1s)
    let body_bytes = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        axum::body::to_bytes(resp.into_body(), 1024 * 1024),
    )
    .await
    .expect("SSE stream should close upon JWT expiration")
    .unwrap();
    let text = String::from_utf8_lossy(&body_bytes);

    assert!(text.contains("alice-visible"), "expected Alice's own event: {text}");
    assert!(!text.contains("power.action"), "non-admin must not receive power.action: {text}");
    assert!(!text.contains("infra.update"), "non-admin must not receive infra.update: {text}");
    assert!(!text.contains("config.updated"), "non-admin must not receive config.updated: {text}");
    assert!(!text.contains("bob-secret"), "non-admin must not receive Tenant B event: {text}");
}

#[tokio::test]
async fn host_header_validation_blocks_dns_rebinding_and_allows_loopback_and_public_url() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = InfraConfig::default(); // auth.mode = Disabled, bind = 127.0.0.1:8430
    cfg.public_url = Some("https://infra.example.org/api".into());
    cfg.monitoring.enable_gpu = false;
    cfg.monitoring.enable_ups = false;

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    // DNS rebinding GET exfiltration attempts MUST be rejected with 403 Forbidden
    for evil_host in [
        "rebind.attacker.example:8430",
        "rebind.attacker.example",
        "evil.localhost:8430",
        "127.0.0.1.evil.example:8430",
        "infra.example.org:9999",
        "user@localhost:8430",
    ] {
        for uri in ["/infra/v1/config", "/infra/v1/telemetry", "/health"] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::HOST, evil_host)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected Host '{evil_host}' on {uri} to be rejected with 403"
            );
        }
    }

    // Duplicate Host headers must also be rejected with 403
    let dup_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::HOST, "localhost:8430")
        .header(header::HOST, "rebind.attacker.example:8430")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(dup_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // INFRA-R4-L1: Missing Host header AND missing URI authority MUST fail closed with 403
    let missing_host_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(missing_host_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Allowed Host headers: loopback forms + configured public_url host[:port]
    for good_host in [
        "127.0.0.1:8430",
        "127.0.0.1",
        "localhost:8430",
        "localhost",
        "[::1]:8430",
        "[::1]",
        "infra.example.org",
        "infra.example.org:443",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(header::HOST, good_host)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected Host '{good_host}' to be allowed"
        );
    }
}

#[tokio::test]
async fn info_redacts_internal_metadata_when_unauthenticated_and_telemetry_uses_fresh_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = InfraConfig::default();
    cfg.infra_id = "infra-redacted-1".into();
    cfg.name = "Secure Node".into();
    cfg.kind = InfraKind::ControlPlane;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("secret-info-token".into()),
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: "https://accounts.google.com".into(),
            client_id: "google-cid".into(),
            allow_github_oauth: true,
            ..Default::default()
        }),
    };
    cfg.monitoring.enable_gpu = false;
    cfg.monitoring.enable_ups = false;

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    let app = build_router(state);

    // Unauthenticated /infra/v1/info redacts endpoints, hostname, drivers, update details, OS/arch
    let (st, unauth_val) = send_json(&app, Method::GET, "/infra/v1/info", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let unauth_info: InfraInfo = serde_json::from_value(unauth_val).unwrap();
    assert_eq!(unauth_info.infra_id, "infra-redacted-1");
    assert_eq!(unauth_info.name, "Secure Node");
    assert_eq!(unauth_info.kind, InfraKind::ControlPlane);
    assert_eq!(unauth_info.auth_mode, InfraAuthMode::PairingToken);
    assert_eq!(
        unauth_info.oidc_issuer.as_deref(),
        Some("https://accounts.google.com")
    );
    assert_eq!(unauth_info.oidc_client_id.as_deref(), Some("google-cid"));
    assert!(unauth_info.auth_providers.contains(&"google".to_string()));
    assert!(unauth_info.auth_providers.contains(&"github".to_string()));
    assert_eq!(unauth_info.protocol_version, "v1");
    // Redacted fields
    assert!(unauth_info.endpoints.is_empty());
    assert!(unauth_info.hostname.is_empty());
    assert!(unauth_info.drivers.is_empty());
    assert!(unauth_info.allocation_modes.is_empty());
    assert!(unauth_info.version.is_empty());
    assert!(unauth_info.update_channel.is_empty());
    assert!(!unauth_info.auto_update_enabled);
    assert!(!unauth_info.allow_client_ping_update);
    assert!(unauth_info.os.is_empty());
    assert!(unauth_info.arch.is_empty());

    // Authenticated /infra/v1/info returns full details
    let (st, auth_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/info",
        Some("secret-info-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auth_info: InfraInfo = serde_json::from_value(auth_val).unwrap();
    assert!(!auth_info.hostname.is_empty());
    assert!(!auth_info.drivers.is_empty());
    assert!(!auth_info.version.is_empty());
    assert!(!auth_info.os.is_empty());

    // GET /infra/v1/telemetry caches snapshot for <5s so back-to-back calls return identical observed_at
    let (st1, t1_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/telemetry",
        Some("secret-info-token"),
        None,
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let t1: HostTelemetrySnapshot = serde_json::from_value(t1_val).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let (st2, t2_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/telemetry",
        Some("secret-info-token"),
        None,
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let t2: HostTelemetrySnapshot = serde_json::from_value(t2_val).unwrap();
    assert_eq!(
        t1.observed_at, t2.observed_at,
        "back-to-back telemetry calls within 5s must serve from fresh cache"
    );
}

#[tokio::test]
async fn sse_terminates_on_config_update_and_enforces_per_tenant_stream_cap() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut cfg = InfraConfig::default();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("initial-pair-token".into()),
        pairing_token_env: None,
        oidc: None,
    };

    let state = InfraAppState::new(cfg.clone(), cfg_path);
    let app = build_router(state.clone());

    // Open 8 concurrent SSE streams (max per tenant = 8)
    let mut open_streams = Vec::new();
    for _ in 0..8 {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/infra/v1/events")
            .header(header::HOST, "127.0.0.1:8430")
            .header(header::AUTHORIZATION, "Bearer initial-pair-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        open_streams.push(resp);
    }

    // 9th concurrent stream for the same tenant is rejected with 429 Too Many Requests
    let req9 = Request::builder()
        .method(Method::GET)
        .uri("/infra/v1/events")
        .header(header::HOST, "127.0.0.1:8430")
        .header(header::AUTHORIZATION, "Bearer initial-pair-token")
        .body(Body::empty())
        .unwrap();
    let resp9 = app.clone().oneshot(req9).await.unwrap();
    assert_eq!(resp9.status(), StatusCode::TOO_MANY_REQUESTS);

    // Dropping one stream frees a slot immediately
    let kept_stream = open_streams.pop().unwrap();
    drop(open_streams);
    let req_again = Request::builder()
        .method(Method::GET)
        .uri("/infra/v1/events")
        .header(header::HOST, "127.0.0.1:8430")
        .header(header::AUTHORIZATION, "Bearer initial-pair-token")
        .body(Body::empty())
        .unwrap();
    let resp_again = app.clone().oneshot(req_again).await.unwrap();
    assert_eq!(resp_again.status(), StatusCode::OK);

    // Rotating pairing token via PUT /infra/v1/config must terminate existing SSE streams immediately
    let mut rotated = cfg.clone();
    rotated.auth.pairing_token = Some("rotated-pair-token".into());
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("initial-pair-token"),
        Some(serde_json::to_value(&rotated).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        axum::body::to_bytes(kept_stream.into_body(), 1024 * 1024),
    )
    .await
    .expect("SSE stream should terminate immediately upon config/auth update")
    .unwrap();
    drop(resp_again);
}

#[tokio::test]
async fn put_config_none_clears_hs256_secret_while_redacted_preserves_it() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let mut cfg = InfraConfig::default();
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::PairingToken,
        pairing_token: Some("admin-pair-token".into()),
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: "https://auth.example.local".into(),
            client_id: "cid".into(),
            hs256_secret: Some("super-secret-hs256".into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, cfg_path.clone());
    let app = build_router(state);

    // GET config returns redacted secret
    let (st, got_val) = send_json(
        &app,
        Method::GET,
        "/infra/v1/config",
        Some("admin-pair-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut cleared: InfraConfig = serde_json::from_value(got_val).unwrap();
    assert_eq!(
        cleared.auth.oidc.as_ref().unwrap().hs256_secret.as_deref(),
        Some("[REDACTED]")
    );

    // Explicitly setting hs256_secret = None MUST clear it on disk and in memory
    cleared.auth.oidc.as_mut().unwrap().hs256_secret = None;
    let (st, put_val) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("admin-pair-token"),
        Some(serde_json::to_value(&cleared).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let put_cfg: InfraConfig = serde_json::from_value(put_val).unwrap();
    assert_eq!(put_cfg.auth.oidc.as_ref().unwrap().hs256_secret, None);

    let disk_cfg = load_config(&cfg_path).unwrap();
    assert_eq!(disk_cfg.auth.oidc.as_ref().unwrap().hs256_secret, None);

    // INFRA-R4-L1: Invalid bind string (non-SocketAddr) MUST be rejected with 400
    let mut invalid_bind = cleared.clone();
    invalid_bind.bind = "not-a-socket-addr".into();
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("admin-pair-token"),
        Some(serde_json::to_value(&invalid_bind).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // INFRA-R4-L1: Setting pairing_token = None MUST clear pairing_token (only Some("[REDACTED]") preserves it)
    let mut cleared_pair = cleared.clone();
    cleared_pair.auth.pairing_token = None;
    let (st, put_val2) = send_json(
        &app,
        Method::PUT,
        "/infra/v1/config",
        Some("admin-pair-token"),
        Some(serde_json::to_value(&cleared_pair).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let put_cfg2: InfraConfig = serde_json::from_value(put_val2).unwrap();
    assert_eq!(put_cfg2.auth.pairing_token, None);

    let disk_cfg2 = load_config(&cfg_path).unwrap();
    assert_eq!(disk_cfg2.auth.pairing_token, None);
}

struct OrphanPendingDriver;

#[async_trait::async_trait]
impl ComputeDriver for OrphanPendingDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Proxmox
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!("pve1"));
        metadata.insert("vm_type".into(), json!("qemu"));
        metadata.insert("vmid".into(), json!(3999));
        Err(DriverError::OrphanPending {
            message: "clone timed out; VM 3999 locked".into(),
            endpoint: Some("pve://pve1/qemu/3999".into()),
            resource_pool: Some(tenant_pool_name("ae-tenant", &req.tenant_id)),
            metadata,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        Ok(env.clone())
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        Ok(env.clone())
    }

    async fn destroy(&self, _env: &ComputeEnvironment) -> DriverResult<()> {
        Ok(())
    }

    async fn status(&self, _env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        Ok(EnvironmentStatus::Error)
    }
}

#[tokio::test]
async fn orphan_pending_provision_failure_retains_error_entry_and_counts_against_tenant_quota() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "orphan-quota-secret-32-bytes-long";
    let issuer = "https://auth.orphan.local";

    let mut cfg = InfraConfig::default();
    cfg.provisioner.default_driver = DriverKind::Proxmox;
    cfg.provisioner.max_envs_per_tenant = 1;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "orphan-client".into(),
            allowed_subjects: vec!["tenant-orphan".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    state
        .drivers
        .write()
        .await
        .register(Arc::new(OrphanPendingDriver));
    let app = build_router(state.clone());

    let tok = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-orphan".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("orphan-client")),
            exp: Some(future_exp()),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    // 1st provision fails with OrphanPending -> 500, and retains an Error entry in state.environments!
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&tok),
        Some(json!({ "name": "orphan-vm-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

    let (st, list_val) = send_json(&app, Method::GET, "/infra/v1/environments", Some(&tok), None).await;
    assert_eq!(st, StatusCode::OK);
    let envs: Vec<ComputeEnvironment> = serde_json::from_value(list_val).unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].status, EnvironmentStatus::Error);
    assert_eq!(envs[0].endpoint.as_deref(), Some("pve://pve1/qemu/3999"));

    // 2nd provision MUST hit 429 Too Many Requests because the Error entry still counts against quota=1!
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&tok),
        Some(json!({ "name": "orphan-vm-2" })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // Deleting the Error entry cleans up and frees the quota slot.
    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/infra/v1/environments/{}", envs[0].id),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(state.environments.read().await.is_empty());
}

struct ControlledDestroyDriver {
    destroy_calls: Arc<std::sync::atomic::AtomicUsize>,
    destroy_started: Arc<tokio::sync::Notify>,
    allow_finish: Arc<tokio::sync::Notify>,
    block_destroy: Arc<std::sync::atomic::AtomicBool>,
    fail_destroy: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl ComputeDriver for ControlledDestroyDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Proxmox
    }

    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment> {
        let now = chrono::Utc::now();
        let mut metadata = BTreeMap::new();
        metadata.insert("node".into(), json!("pve1"));
        metadata.insert("vm_type".into(), json!("qemu"));
        metadata.insert("vmid".into(), json!(3600));
        Ok(ComputeEnvironment {
            id: req.env_id.clone(),
            tenant_id: req.tenant_id.clone(),
            name: req.name.clone(),
            driver: DriverKind::Proxmox,
            allocation_mode: req.allocation_mode,
            status: EnvironmentStatus::Running,
            endpoint: Some("pve://pve1/qemu/3600".into()),
            resource_pool: Some(tenant_pool_name("ae-tenant", &req.tenant_id)),
            metadata,
            created_at: now,
            updated_at: now,
        })
    }

    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        Ok(env.clone())
    }

    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment> {
        Ok(env.clone())
    }

    async fn destroy(&self, _env: &ComputeEnvironment) -> DriverResult<()> {
        self.destroy_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.block_destroy.load(std::sync::atomic::Ordering::SeqCst) {
            self.destroy_started.notify_one();
            self.allow_finish.notified().await;
        }
        if self.fail_destroy.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DriverError::Http("transient destroy failure".into()));
        }
        Ok(())
    }

    async fn status(&self, _env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus> {
        Ok(EnvironmentStatus::Running)
    }
}

#[tokio::test]
async fn concurrent_delete_environment_returns_conflict_and_destroys_once() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let secret = "concurrent-delete-secret-32-bytes";
    let issuer = "https://auth.delrace.local";

    let mut cfg = InfraConfig::default();
    cfg.provisioner.default_driver = DriverKind::Proxmox;
    cfg.provisioner.max_envs_per_tenant = 4;
    cfg.auth = InfraAuthConfig {
        mode: InfraAuthMode::Oidc,
        pairing_token: None,
        pairing_token_env: None,
        oidc: Some(InfraOidcConfig {
            issuer_url: issuer.into(),
            client_id: "delrace-client".into(),
            allowed_subjects: vec!["tenant-alice".into()],
            hs256_secret: Some(secret.into()),
            ..Default::default()
        }),
    };

    let destroy_calls = Arc::new(AtomicUsize::new(0));
    let destroy_started = Arc::new(tokio::sync::Notify::new());
    let allow_finish = Arc::new(tokio::sync::Notify::new());
    let block_destroy = Arc::new(AtomicBool::new(true));
    let fail_destroy = Arc::new(AtomicBool::new(false));

    let driver = Arc::new(ControlledDestroyDriver {
        destroy_calls: destroy_calls.clone(),
        destroy_started: destroy_started.clone(),
        allow_finish: allow_finish.clone(),
        block_destroy: block_destroy.clone(),
        fail_destroy: fail_destroy.clone(),
    });

    let state = InfraAppState::new(cfg, dir.path().join("config.toml"));
    state.drivers.write().await.register(driver);
    let app = build_router(state.clone());

    let tok = sign_hs256_jwt(
        &JwtClaims {
            sub: "tenant-alice".into(),
            iss: Some(issuer.into()),
            aud: Some(json!("delrace-client")),
            exp: Some(future_exp()),
            nbf: None,
            email: None,
            email_verified: None,
            groups: vec![],
            roles: vec![],
        },
        secret,
    );

    // Provision an environment to delete.
    let (st, created_val) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&tok),
        Some(json!({ "name": "alice-vm-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let env: ComputeEnvironment = serde_json::from_value(created_val).unwrap();
    let del_path = format!("/infra/v1/environments/{}", env.id);

    // Start first DELETE which blocks inside driver.destroy().
    let app1 = app.clone();
    let tok1 = tok.clone();
    let del_path1 = del_path.clone();
    let started_fut = destroy_started.notified();
    let first_delete = tokio::spawn(async move {
        send_json(&app1, Method::DELETE, &del_path1, Some(&tok1), None).await
    });
    started_fut.await;

    // Duplicate concurrent DELETE while first destroy is in-flight MUST return 409 Conflict
    // and MUST NOT invoke driver.destroy() a second time.
    let (dup_status, _) = send_json(&app, Method::DELETE, &del_path, Some(&tok), None).await;
    assert_eq!(dup_status, StatusCode::CONFLICT);
    assert_eq!(destroy_calls.load(Ordering::SeqCst), 1);

    // Spawning a session in an environment currently being deleted also returns 409 Conflict.
    let (sess_status, _) = send_json(
        &app,
        Method::POST,
        "/infra/v1/sessions",
        Some(&tok),
        Some(json!({ "name": "late-session", "environment_id": env.id })),
    )
    .await;
    assert_eq!(sess_status, StatusCode::CONFLICT);

    // Release the first DELETE -> succeeds with 200 OK and driver.destroy() was called only once.
    allow_finish.notify_one();
    let (first_status, _) = first_delete.await.unwrap();
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(destroy_calls.load(Ordering::SeqCst), 1);
    assert!(state.environments.read().await.is_empty());

    // Any subsequent DELETE after completion returns 404 Not Found without calling destroy.
    let (after_status, _) = send_json(&app, Method::DELETE, &del_path, Some(&tok), None).await;
    assert_eq!(after_status, StatusCode::NOT_FOUND);
    assert_eq!(destroy_calls.load(Ordering::SeqCst), 1);

    // If driver.destroy() fails, the in-flight deletion marker MUST be cleaned up so a retry succeeds.
    block_destroy.store(false, Ordering::SeqCst);
    fail_destroy.store(true, Ordering::SeqCst);
    let (st2, created2) = send_json(
        &app,
        Method::POST,
        "/infra/v1/environments",
        Some(&tok),
        Some(json!({ "name": "alice-vm-2" })),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    let env2: ComputeEnvironment = serde_json::from_value(created2).unwrap();
    let del_path2 = format!("/infra/v1/environments/{}", env2.id);

    let (fail_st, _) = send_json(&app, Method::DELETE, &del_path2, Some(&tok), None).await;
    assert_eq!(fail_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(state.environments.read().await.contains_key(&env2.id));

    fail_destroy.store(false, Ordering::SeqCst);
    let (retry_st, _) = send_json(&app, Method::DELETE, &del_path2, Some(&tok), None).await;
    assert_eq!(retry_st, StatusCode::OK);
    assert!(!state.environments.read().await.contains_key(&env2.id));
}
