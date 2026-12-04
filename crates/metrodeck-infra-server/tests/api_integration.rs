use std::time::{SystemTime, UNIX_EPOCH};

use metrodeck_infra_protocol::{
    ComputeEnvironment, HostTelemetrySnapshot, InfraAuthConfig, InfraAuthMode, InfraConfig,
    InfraInfo, InfraKind, InfraOidcConfig, InfraSession, MonitoringConfig, PowerActionResult,
    UpdateResponse,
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
    let mut builder = Request::builder().method(method).uri(uri);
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
            email: Some("alice@example.com".into()),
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
            email: Some("bob@example.com".into()),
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
            email: Some("ops@example.com".into()),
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
            email: None,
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
        Some("ae-tenant-tenant-alice")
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
    assert_eq!(env_b.resource_pool.as_deref(), Some("ae-tenant-tenant-bob"));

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
