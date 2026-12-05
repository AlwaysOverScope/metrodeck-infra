use std::time::Duration;

use metrodeck_infra_protocol::InfraAuthMode;
use metrodeck_infra_server::cli::Cli;
use metrodeck_infra_server::config::{is_loopback_bind, load_config, save_config_atomic};
use metrodeck_infra_server::{InfraAppState, build_router};
use anyhow::{Context, Result};
use clap::Parser;
use serde_json::json;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = load_config(&cli.config)?;

    if let Some(bind) = cli.bind {
        cfg.bind = bind;
    }
    if let Some(mode) = cli.mode {
        cfg.kind = mode.into();
    }
    if let Some(auth) = cli.auth {
        cfg.auth.mode = auth.into();
    }
    if let Some(token) = cli.pairing_token {
        cfg.auth.pairing_token = Some(token);
        if cfg.auth.mode == InfraAuthMode::Disabled {
            cfg.auth.mode = InfraAuthMode::PairingToken;
        }
    }
    if cli.oidc_issuer.is_some()
        || cli.oidc_client_id.is_some()
        || !cli.oidc_admin_subs.is_empty()
        || !cli.oidc_admin_emails.is_empty()
        || !cli.oidc_allowed_subs.is_empty()
        || !cli.oidc_allowed_emails.is_empty()
    {
        let mut oidc = cfg.auth.oidc.unwrap_or_default();
        if let Some(iss) = cli.oidc_issuer {
            oidc.issuer_url = iss;
        }
        if let Some(cid) = cli.oidc_client_id {
            oidc.client_id = cid;
        }
        if !cli.oidc_admin_subs.is_empty() {
            oidc.admin_subjects = cli.oidc_admin_subs;
        }
        if !cli.oidc_admin_emails.is_empty() {
            oidc.admin_emails = cli.oidc_admin_emails;
        }
        if !cli.oidc_allowed_subs.is_empty() {
            oidc.allowed_subjects = cli.oidc_allowed_subs;
        }
        if !cli.oidc_allowed_emails.is_empty() {
            oidc.allowed_emails = cli.oidc_allowed_emails;
        }
        cfg.auth.oidc = Some(oidc);
        if cfg.auth.mode == InfraAuthMode::Disabled {
            cfg.auth.mode = InfraAuthMode::Oidc;
        }
    }
    if cli.auto_update {
        cfg.update_policy.auto_update = true;
    }
    if let Some(pub_url) = cli.public_url {
        let trimmed = pub_url.trim().to_string();
        cfg.public_url = if trimmed.is_empty() { None } else { Some(trimmed) };
    }

    if cli.init_config {
        save_config_atomic(&cli.config, &cfg)?;
        tracing::info!(
            path = %cli.config.display(),
            kind = %cfg.kind,
            auth_mode = %cfg.auth.mode,
            bind = %cfg.bind,
            "Initialized ae-infra configuration"
        );
        return Ok(());
    }

    if cfg.auth.mode == InfraAuthMode::Disabled
        && !is_loopback_bind(&cfg.bind)
        && !cli.allow_insecure_bind
    {
        anyhow::bail!(
            "refusing to bind '{}' with auth.mode = disabled; bind to loopback (127.0.0.1 / [::1]), enable pairing_token/oidc auth, or explicitly pass --allow-insecure-bind (AE_INFRA_ALLOW_INSECURE_BIND=1)",
            cfg.bind
        );
    }

    let bind_addr = cfg.bind.clone();
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("failed to read local bound address")?;

    let state = InfraAppState::new(cfg.clone(), cli.config.clone()).with_bound_addr(local_addr);

    // Background telemetry poller emitting live SSE updates.
    let bg_state = state.clone();
    tokio::spawn(async move {
        loop {
            let interval_secs = bg_state
                .config
                .read()
                .await
                .monitoring
                .poll_interval_secs
                .max(1);
            let snap = bg_state.collect_and_cache_telemetry().await;
            bg_state.emit_event(
                "telemetry.snapshot",
                None,
                serde_json::to_value(&snap).unwrap_or_else(|_| json!({})),
            );
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;
        }
    });

    // Autonomous background self-update loop (when `update_policy.auto_update = true`).
    metrodeck_infra_server::updater::spawn_auto_update_loop(state.clone());

    let router = build_router(state);

    tracing::info!(
        infra_id = %cfg.infra_id,
        kind = %cfg.kind,
        auth_mode = %cfg.auth.mode,
        bind = %local_addr,
        config = %cli.config.display(),
        "ae-infra listening"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .context("ae-infra HTTP server exited with error")
}
