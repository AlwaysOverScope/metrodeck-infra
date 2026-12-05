use std::path::PathBuf;

use metrodeck_infra_protocol::{InfraAuthMode, InfraKind};
use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliMode {
    HostNode,
    ControlPlane,
    LocalHosted,
}

impl From<CliMode> for InfraKind {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::HostNode => InfraKind::HostNode,
            CliMode::ControlPlane => InfraKind::ControlPlane,
            CliMode::LocalHosted => InfraKind::LocalHosted,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliAuthMode {
    Disabled,
    PairingToken,
    Oidc,
}

impl From<CliAuthMode> for InfraAuthMode {
    fn from(value: CliAuthMode) -> Self {
        match value {
            CliAuthMode::Disabled => InfraAuthMode::Disabled,
            CliAuthMode::PairingToken => InfraAuthMode::PairingToken,
            CliAuthMode::Oidc => InfraAuthMode::Oidc,
        }
    }
}

/// `ae-infra` — Standalone Auto-Entity host-node & multi-tenant control-plane daemon.
#[derive(Debug, Parser)]
#[command(name = "metrodeck-infra", version, about)]
pub struct Cli {
    /// Address and port to bind the HTTP/SSE API (e.g. `127.0.0.1:8430`).
    #[arg(long, env = "AE_INFRA_BIND")]
    pub bind: Option<String>,

    /// Path to `config.toml`.
    #[arg(long, env = "AE_INFRA_CONFIG", default_value = "ae-infra.toml")]
    pub config: PathBuf,

    /// Infra operational mode (`host-node`, `control-plane`, or `local-hosted`).
    #[arg(long, value_enum, env = "AE_INFRA_MODE")]
    pub mode: Option<CliMode>,

    /// Authentication mode (`disabled`, `pairing-token`, or `oidc`).
    #[arg(long, value_enum, env = "AE_INFRA_AUTH")]
    pub auth: Option<CliAuthMode>,

    /// Pairing bearer token when `--auth pairing-token` is enabled.
    #[arg(long, env = "AE_INFRA_PAIRING_TOKEN")]
    pub pairing_token: Option<String>,

    /// OIDC issuer URL (e.g. `https://accounts.google.com`) when `--auth oidc` is enabled.
    #[arg(long, env = "AE_INFRA_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,

    /// OIDC client ID when `--auth oidc` is enabled.
    #[arg(long, env = "AE_INFRA_OIDC_CLIENT_ID")]
    pub oidc_client_id: Option<String>,

    /// Grant Infra admin role to specific OIDC `sub` subject(s) (repeatable).
    #[arg(long = "oidc-admin-sub", env = "AE_INFRA_OIDC_ADMIN_SUBS", value_delimiter = ',')]
    pub oidc_admin_subs: Vec<String>,

    /// Grant Infra admin role to specific verified email(s) (repeatable).
    #[arg(long = "oidc-admin-email", env = "AE_INFRA_OIDC_ADMIN_EMAILS", value_delimiter = ',')]
    pub oidc_admin_emails: Vec<String>,

    /// Restrict OIDC login to specific `sub` subject(s) (repeatable).
    #[arg(long = "oidc-allowed-sub", env = "AE_INFRA_OIDC_ALLOWED_SUBS", value_delimiter = ',')]
    pub oidc_allowed_subs: Vec<String>,

    /// Restrict OIDC login to specific verified email(s) (repeatable).
    #[arg(long = "oidc-allowed-email", env = "AE_INFRA_OIDC_ALLOWED_EMAILS", value_delimiter = ',')]
    pub oidc_allowed_emails: Vec<String>,

    /// Enable autonomous background self-updates from GitHub Releases.
    #[arg(long, default_value_t = false, env = "AE_INFRA_AUTO_UPDATE")]
    pub auto_update: bool,

    /// Optional public HTTPS URL advertised in `/infra/v1/info` (e.g. `https://infra.example.com`).
    #[arg(long, env = "AE_INFRA_PUBLIC_URL")]
    pub public_url: Option<String>,

    /// Write a starter config file to `--config` and exit without starting the server.
    #[arg(long, default_value_t = false)]
    pub init_config: bool,

    /// Allow binding to a non-loopback address when authentication is disabled (unsafe).
    #[arg(long, default_value_t = false, env = "AE_INFRA_ALLOW_INSECURE_BIND")]
    pub allow_insecure_bind: bool,
}
