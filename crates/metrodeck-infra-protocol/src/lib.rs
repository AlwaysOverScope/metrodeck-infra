use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol version spoken by `/infra/v1/*`.
pub const INFRA_PROTOCOL_VERSION: &str = "v1";

/// Operational mode of an `ae-infra` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InfraKind {
    /// Single Linux/macOS/WSL host or VM running sessions directly on the host.
    #[default]
    HostNode,
    /// Hypervisor / cloud controller dynamically provisioning per-tenant or per-session VMs/containers.
    ControlPlane,
    /// Embedded Local Infra Mode exposed directly by a user's `ae-daemon`.
    LocalHosted,
}

impl std::fmt::Display for InfraKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostNode => write!(f, "host_node"),
            Self::ControlPlane => write!(f, "control_plane"),
            Self::LocalHosted => write!(f, "local_hosted"),
        }
    }
}

/// Authentication mode for an `ae-infra` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InfraAuthMode {
    /// Open/shared access for trusted LAN / Tailscale / solo homelab — no login required.
    #[default]
    Disabled,
    /// Single shared bearer token without per-user accounts.
    PairingToken,
    /// Multi-tenant OIDC/JWT authentication mapping `sub` -> `tenant_id`.
    Oidc,
}

impl std::fmt::Display for InfraAuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "disabled"),
            Self::PairingToken => write!(f, "pairing_token"),
            Self::Oidc => write!(f, "oidc"),
        }
    }
}

/// Additional OIDC / OAuth identity provider accepted alongside the primary issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedIdentityProvider {
    /// `"google"` | `"github"` | `"gitlab"` | `"microsoft"` | `"authentik"` | `"keycloak"` | `"okta"` | `"custom_oidc"`
    pub provider: String,
    /// OIDC issuer URL (empty for standard GitHub OAuth REST verification).
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// OIDC & Multi-OAuth configuration when `auth.mode = "oidc"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InfraOidcConfig {
    /// Primary OIDC issuer URL (e.g. `"https://accounts.google.com"` or `"https://auth.example.com/application/o/ae-infra/"`).
    pub issuer_url: String,
    /// OAuth/OIDC client ID.
    pub client_id: String,
    /// Expected JWT audience (`aud`), if enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// OIDC groups / roles granted Infra admin privileges (config, power, self-update, cross-tenant ops).
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Explicit admin subject IDs (`sub`, or `github:<id>`). When any `admin_*` list is non-empty,
    /// ONLY matched accounts receive `is_admin = true`, while `allowed_*` accounts are sandboxed tenants.
    #[serde(default)]
    pub admin_subjects: Vec<String>,
    /// Explicit admin email addresses (case-insensitive).
    #[serde(default)]
    pub admin_emails: Vec<String>,
    /// Allowlist of OIDC `sub` values permitted to access this Infra (sandboxed members when `admin_*` is set).
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// Allowlist of verified email addresses permitted to access this Infra (case-insensitive).
    #[serde(default)]
    pub allowed_emails: Vec<String>,
    /// Additional OAuth/OIDC providers accepted on this Infra (Google, GitHub, GitLab, Microsoft, Authentik, Keycloak, etc.).
    #[serde(default)]
    pub trusted_providers: Vec<TrustedIdentityProvider>,
    /// Allow verifying standard GitHub OAuth bearer tokens (`gho_...`/`ghu_...`) via GitHub API.
    #[serde(default)]
    pub allow_github_oauth: bool,
    /// GitHub OAuth App client ID used with `POST /applications/{client_id}/token` to verify audience binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_client_id: Option<String>,
    /// GitHub OAuth App client secret (prefer `github_client_secret_env` in production).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_client_secret: Option<String>,
    /// Environment variable (`AE_INFRA_*`) holding the GitHub OAuth App client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_client_secret_env: Option<String>,
    /// Explicitly allow unverified opaque GitHub PATs via `/user` when no GitHub OAuth app secret is configured (unsafe; default false).
    #[serde(default)]
    pub allow_unverified_github_pat: bool,
    /// Optional explicit JWKS URL override (otherwise fetched from `{issuer_url}/.well-known/openid-configuration`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Optional environment variable holding an HMAC-SHA256 shared secret (for dev/test or symmetric IdPs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hs256_secret_env: Option<String>,
    /// Optional inline HMAC-SHA256 secret (primarily for tests / local dev).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hs256_secret: Option<String>,
    /// Explicitly allow any authenticated user from a trusted IdP when all allowlists are empty.
    #[serde(default)]
    pub allow_open_idp_tenants: bool,
}

/// Per-Infra authentication settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InfraAuthConfig {
    #[serde(default)]
    pub mode: InfraAuthMode,
    /// Shared bearer token used when `mode = "pairing_token"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_token: Option<String>,
    /// Optional env var holding the pairing token (takes precedence if `pairing_token` is unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_token_env: Option<String>,
    /// OIDC settings used when `mode = "oidc"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<InfraOidcConfig>,
}

/// Host & UPS monitoring probe configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitoringConfig {
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub enable_gpu: bool,
    #[serde(default = "default_true")]
    pub enable_ups: bool,
    /// NUT UPS target passed to `upsc`, e.g. `"ups@localhost"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nut_ups_name: Option<String>,
    /// Path or binary name for NUT `upsc`.
    #[serde(default = "default_upsc_bin")]
    pub upsc_bin: String,
    /// Mount path inspected for disk usage metrics.
    #[serde(default = "default_disk_mount_path")]
    pub disk_mount_path: String,
    /// Warning temperature threshold in Celsius.
    #[serde(default = "default_temp_warn_c")]
    pub temp_warn_c: f64,
    /// Critical temperature threshold in Celsius.
    #[serde(default = "default_temp_critical_c")]
    pub temp_critical_c: f64,
}

fn default_poll_interval_secs() -> u64 {
    5
}
fn default_true() -> bool {
    true
}
fn default_upsc_bin() -> String {
    "upsc".to_string()
}
fn default_disk_mount_path() -> String {
    "/".to_string()
}
fn default_temp_warn_c() -> f64 {
    75.0
}
fn default_temp_critical_c() -> f64 {
    90.0
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: default_poll_interval_secs(),
            enable_gpu: true,
            enable_ups: true,
            nut_ups_name: None,
            upsc_bin: default_upsc_bin(),
            disk_mount_path: default_disk_mount_path(),
            temp_warn_c: default_temp_warn_c(),
            temp_critical_c: default_temp_critical_c(),
        }
    }
}

/// Power & UPS automated drain/shutdown policy configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerPolicyConfig {
    /// Automatically evaluate drain actions when UPS enters low battery / critical state.
    #[serde(default = "default_true")]
    pub enable_auto_drain: bool,
    /// Battery charge percentage at or below which graceful drain is triggered (default 15%).
    #[serde(default = "default_ups_low_battery_pct")]
    pub ups_low_battery_pct: f64,
    /// Remaining UPS runtime (seconds) at or below which graceful drain is triggered (default 300s).
    #[serde(default = "default_ups_low_runtime_sec")]
    pub ups_low_runtime_sec: u64,
    /// Grace period in seconds given to sessions/VMs to checkpoint before poweroff.
    #[serde(default = "default_drain_grace_secs")]
    pub drain_grace_secs: u64,
    /// Whether critical UPS policy should recommend immediate host shutdown after drain.
    #[serde(default)]
    pub shutdown_on_critical_ups: bool,
    /// Optional MAC address for Wake-on-LAN actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_mac: Option<String>,
    /// Optional broadcast address for WoL magic packets (default `255.255.255.255:9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_broadcast: Option<String>,
}

fn default_ups_low_battery_pct() -> f64 {
    15.0
}
fn default_ups_low_runtime_sec() -> u64 {
    300
}
fn default_drain_grace_secs() -> u64 {
    60
}

impl Default for PowerPolicyConfig {
    fn default() -> Self {
        Self {
            enable_auto_drain: true,
            ups_low_battery_pct: default_ups_low_battery_pct(),
            ups_low_runtime_sec: default_ups_low_runtime_sec(),
            drain_grace_secs: default_drain_grace_secs(),
            shutdown_on_critical_ups: false,
            wol_mac: None,
            wol_broadcast: None,
        }
    }
}

/// Session / environment allocation strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionAllocationMode {
    /// Fast local tmux/sandbox sessions directly on the host.
    #[default]
    SharedHost,
    /// Persistent dev VM/container owned by the logged-in tenant.
    VmPerTenant,
    /// Ephemeral cloned VM/container created per agent session and torn down on close.
    VmPerSession,
}

/// Compute provisioner driver identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    #[default]
    Local,
    Docker,
    Proxmox,
    Digitalocean,
    CloudVm,
    SshPool,
}

impl std::fmt::Display for DriverKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local => write!(f, "local"),
            Self::Docker => write!(f, "docker"),
            Self::Proxmox => write!(f, "proxmox"),
            Self::Digitalocean => write!(f, "digitalocean"),
            Self::CloudVm => write!(f, "cloud_vm"),
            Self::SshPool => write!(f, "ssh_pool"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LocalDriverConfig {
    /// Base workspace root for local environments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    /// Optional `lock-ai` daemon endpoint on localhost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockai_endpoint: Option<String>,
    /// Optional systemd unit name if managed via systemd.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_unit: Option<String>,
    /// Whether to spawn tmux sessions for local environments (default false unless requested).
    #[serde(default)]
    pub use_tmux: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDriverConfig {
    /// Container runtime CLI (`"docker"` or `"podman"`).
    #[serde(default = "default_docker_runtime")]
    pub runtime: String,
    /// Default container image for provisioned environments.
    #[serde(default = "default_docker_image")]
    pub default_image: String,
    /// Optional `/dev/kvm` and `/dev/vhost-vsock` passthrough for nested microVMs.
    #[serde(default)]
    pub pass_kvm: bool,
    /// Network prefix for per-tenant isolated networks (default `"ae-tenant"` -> `ae-tenant-<id>`).
    #[serde(default = "default_tenant_prefix")]
    pub network_prefix: String,
}

fn default_docker_runtime() -> String {
    "docker".to_string()
}
fn default_docker_image() -> String {
    "ghcr.io/auto-entity/ae-sandbox:latest".to_string()
}
fn default_tenant_prefix() -> String {
    "ae-tenant".to_string()
}

impl Default for DockerDriverConfig {
    fn default() -> Self {
        Self {
            runtime: default_docker_runtime(),
            default_image: default_docker_image(),
            pass_kvm: false,
            network_prefix: default_tenant_prefix(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxmoxDriverConfig {
    /// Proxmox VE API base URL, e.g. `"https://proxmox.lan:8006/api2/json"`.
    pub api_url: String,
    /// Target Proxmox node name, e.g. `"pve"`.
    pub node: String,
    /// `"qemu"` (KVM VM) or `"lxc"`.
    #[serde(default = "default_pve_vm_type")]
    pub vm_type: String,
    /// Template VMID to clone for new environments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_vmid: Option<u64>,
    /// Starting VMID range for auto-allocated clones (default 3000).
    #[serde(default = "default_pve_vmid_start")]
    pub vmid_start: u64,
    /// Proxmox API token ID, e.g. `"auto-entity@pve!controller"`.
    #[serde(default)]
    pub token_id: String,
    /// Environment variable name holding the PVE API token secret.
    #[serde(default = "default_pve_token_env")]
    pub token_secret_env: String,
    /// Allow self-signed TLS certificates on homelab PVE nodes.
    #[serde(default)]
    pub insecure_tls: bool,
    /// Pool prefix for tenant isolation (default `"ae-tenant"` -> `ae-tenant-<id>`).
    #[serde(default = "default_tenant_prefix")]
    pub pool_prefix: String,
}

fn default_pve_vm_type() -> String {
    "qemu".to_string()
}
fn default_pve_vmid_start() -> u64 {
    3000
}
fn default_pve_token_env() -> String {
    "PVE_API_TOKEN_SECRET".to_string()
}

impl Default for ProxmoxDriverConfig {
    fn default() -> Self {
        Self {
            api_url: String::new(),
            node: "pve".to_string(),
            vm_type: default_pve_vm_type(),
            template_vmid: None,
            vmid_start: default_pve_vmid_start(),
            token_id: String::new(),
            token_secret_env: default_pve_token_env(),
            insecure_tls: false,
            pool_prefix: default_tenant_prefix(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigitalOceanDriverConfig {
    /// API base URL (overridable for testing; defaults to `"https://api.digitalocean.com/v2"`).
    #[serde(default = "default_do_api_url")]
    pub api_url: String,
    /// Environment variable containing the DigitalOcean API token.
    #[serde(default = "default_do_token_env")]
    pub token_env: String,
    #[serde(default = "default_do_region")]
    pub region: String,
    #[serde(default = "default_do_size")]
    pub size: String,
    #[serde(default = "default_do_image")]
    pub image: String,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
}

fn default_do_api_url() -> String {
    "https://api.digitalocean.com/v2".to_string()
}
fn default_do_token_env() -> String {
    "DO_API_TOKEN".to_string()
}
fn default_do_region() -> String {
    "nyc3".to_string()
}
fn default_do_size() -> String {
    "s-2vcpu-4gb".to_string()
}
fn default_do_image() -> String {
    "ubuntu-24-04-x64".to_string()
}

impl Default for DigitalOceanDriverConfig {
    fn default() -> Self {
        Self {
            api_url: default_do_api_url(),
            token_env: default_do_token_env(),
            region: default_do_region(),
            size: default_do_size(),
            image: default_do_image(),
            ssh_keys: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CloudVmDriverConfig {
    /// Vendor label (e.g. `"hetzner"`, `"aws"`, `"vultr"`, `"gcp"`).
    #[serde(default = "default_cloud_vendor")]
    pub vendor: String,
    #[serde(default = "default_cloud_region")]
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision_webhook: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_webhook: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_webhook: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destroy_webhook: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_init_template: Option<String>,
}

fn default_cloud_vendor() -> String {
    "hetzner".to_string()
}
fn default_cloud_region() -> String {
    "fsn1".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SshPoolDriverConfig {
    /// Pool of SSH targets (e.g. `["operator@10.20.0.50", "operator@10.20.0.51"]`).
    #[serde(default)]
    pub targets: Vec<String>,
    /// Optional systemd unit managed on remote hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_unit: Option<String>,
}

/// Compute provisioner configuration supporting all 6 backend types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionerConfig {
    #[serde(default)]
    pub default_driver: DriverKind,
    #[serde(default)]
    pub default_allocation_mode: SessionAllocationMode,
    /// Maximum number of active environments a non-admin tenant may provision.
    #[serde(default = "default_max_envs_per_tenant")]
    pub max_envs_per_tenant: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<LocalDriverConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker: Option<DockerDriverConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox: Option<ProxmoxDriverConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digitalocean: Option<DigitalOceanDriverConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_vm: Option<CloudVmDriverConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_pool: Option<SshPoolDriverConfig>,
}

fn default_max_envs_per_tenant() -> usize {
    8
}

impl Default for ProvisionerConfig {
    fn default() -> Self {
        Self {
            default_driver: DriverKind::Local,
            default_allocation_mode: SessionAllocationMode::SharedHost,
            max_envs_per_tenant: default_max_envs_per_tenant(),
            local: Some(LocalDriverConfig::default()),
            docker: None,
            proxmox: None,
            digitalocean: None,
            cloud_vm: None,
            ssh_pool: None,
        }
    }
}

impl ProvisionerConfig {
    /// Returns the list of configured / available drivers for `/infra/v1/info`.
    pub fn enabled_drivers(&self) -> Vec<DriverKind> {
        let mut drivers = Vec::new();
        if self.local.is_some() || self.default_driver == DriverKind::Local {
            drivers.push(DriverKind::Local);
        }
        if self.docker.is_some() {
            drivers.push(DriverKind::Docker);
        }
        if self.proxmox.is_some() {
            drivers.push(DriverKind::Proxmox);
        }
        if self.digitalocean.is_some() {
            drivers.push(DriverKind::Digitalocean);
        }
        if self.cloud_vm.is_some() {
            drivers.push(DriverKind::CloudVm);
        }
        if self.ssh_pool.is_some() {
            drivers.push(DriverKind::SshPool);
        }
        if !drivers.contains(&self.default_driver) {
            drivers.push(self.default_driver);
        }
        drivers
    }
}

/// Self-update and client-pinged update policy for `ae-infra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfraUpdatePolicy {
    /// Periodically check for newer `ae-infra` releases and self-update automatically.
    #[serde(default)]
    pub auto_update: bool,
    /// Allow authenticated Admin Desktop/Android clients to trigger an update when client version > Infra version.
    #[serde(default = "default_true")]
    pub allow_client_ping_update: bool,
    /// Release channel (`"stable"` | `"beta"` | `"nightly"`).
    #[serde(default = "default_update_channel")]
    pub channel: String,
    /// GitHub repository (`owner/repo`) checked for `ae-infra` release assets.
    #[serde(default = "default_update_repo")]
    pub github_repo: String,
    /// Optional self-hosted `releases.json` manifest URL (overrides GitHub Releases when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    /// Background update check interval in minutes (minimum 15m).
    #[serde(default = "default_update_check_minutes")]
    pub check_interval_minutes: u64,
    /// Optional hex-encoded 32-byte Ed25519 public key used to verify release binary `.sig` signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_public_key_hex: Option<String>,
}

fn default_update_channel() -> String {
    "stable".to_string()
}
fn default_update_repo() -> String {
    "AlwaysOverScope/metrodeck-infra".to_string()
}
fn default_update_check_minutes() -> u64 {
    60
}

impl Default for InfraUpdatePolicy {
    fn default() -> Self {
        Self {
            auto_update: false,
            allow_client_ping_update: true,
            channel: default_update_channel(),
            github_repo: default_update_repo(),
            manifest_url: None,
            check_interval_minutes: default_update_check_minutes(),
            ed25519_public_key_hex: None,
        }
    }
}

/// Top-level persisted configuration (`config.toml`) for an `ae-infra` instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InfraConfig {
    #[serde(default = "default_infra_id")]
    pub infra_id: String,
    #[serde(default = "default_infra_name")]
    pub name: String,
    #[serde(default)]
    pub kind: InfraKind,
    #[serde(default = "default_bind_addr")]
    pub bind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Explicit additional browser origins allowed by CORS and CSRF checks (e.g. `https://my-node.tail1234.ts.net`).
    #[serde(default)]
    pub allowed_cors_origins: Vec<String>,
    #[serde(default)]
    pub auth: InfraAuthConfig,
    #[serde(default)]
    pub monitoring: MonitoringConfig,
    #[serde(default)]
    pub power_policy: PowerPolicyConfig,
    #[serde(default)]
    pub provisioner: ProvisionerConfig,
    #[serde(default)]
    pub update_policy: InfraUpdatePolicy,
}

fn default_infra_id() -> String {
    format!("infra-{}", uuid::Uuid::now_v7())
}
fn default_infra_name() -> String {
    "ae-infra-node".to_string()
}
fn default_bind_addr() -> String {
    "127.0.0.1:8430".to_string()
}

impl Default for InfraConfig {
    fn default() -> Self {
        Self {
            infra_id: default_infra_id(),
            name: default_infra_name(),
            kind: InfraKind::HostNode,
            bind: default_bind_addr(),
            public_url: None,
            allowed_cors_origins: Vec::new(),
            auth: InfraAuthConfig::default(),
            monitoring: MonitoringConfig::default(),
            power_policy: PowerPolicyConfig::default(),
            provisioner: ProvisionerConfig::default(),
            update_policy: InfraUpdatePolicy::default(),
        }
    }
}

/// Reachable endpoint candidate advertised by `GET /infra/v1/info` for automatic LAN -> Tailscale -> Public racing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfraEndpointCandidate {
    /// `"lan"` | `"tailscale"` | `"public"` | `"localhost"`
    pub kind: String,
    pub url: String,
    pub priority: u8,
}

/// Public discovery metadata returned by `GET /infra/v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfraInfo {
    pub infra_id: String,
    pub name: String,
    pub kind: InfraKind,
    pub auth_mode: InfraAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_client_id: Option<String>,
    /// Enabled OAuth/OIDC provider names (e.g. `["google", "github", "gitlab"]`) so clients know what login buttons work.
    #[serde(default)]
    pub auth_providers: Vec<String>,
    pub version: String,
    pub protocol_version: String,
    #[serde(default)]
    pub auto_update_enabled: bool,
    #[serde(default = "default_true")]
    pub allow_client_ping_update: bool,
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    pub drivers: Vec<DriverKind>,
    pub allocation_modes: Vec<SessionAllocationMode>,
    #[serde(default)]
    pub endpoints: Vec<InfraEndpointCandidate>,
    pub hostname: String,
    pub os: String,
    pub arch: String,
}

/// Operational health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Warning,
    Critical,
    Offline,
    #[default]
    Unknown,
}

/// Load averages (1m / 5m / 15m).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// GPU telemetry entry (e.g. from `nvidia-smi`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuTelemetry {
    pub index: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilization_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_watts: Option<f64>,
}

/// UPS telemetry snapshot (NUT `upsc` compatible).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpsTelemetry {
    /// Raw UPS status flags, e.g. `"OL"`, `"OB DISCHRG"`, `"OB LB"`.
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_charge_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_runtime_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_voltage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_watts: Option<f64>,
    #[serde(default)]
    pub health: HealthState,
}

/// Complete host telemetry snapshot returned by `GET /infra/v1/telemetry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostTelemetrySnapshot {
    pub infra_id: String,
    pub hostname: String,
    pub health: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_pct: Option<f64>,
    pub cpu_cores: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_used_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_avg: Option<LoadAvg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_sec: Option<u64>,
    #[serde(default)]
    pub gpus: Vec<GpuTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ups: Option<UpsTelemetry>,
    #[serde(default)]
    pub alerts: Vec<String>,
    pub observed_at: DateTime<Utc>,
}

/// Lifecycle state of a provisioned compute environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentStatus {
    Provisioning,
    Running,
    Stopped,
    Draining,
    Error,
    Destroyed,
}

/// A compute environment (local sandbox, container, or VM) owned by a tenant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputeEnvironment {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub driver: DriverKind,
    pub allocation_mode: SessionAllocationMode,
    pub status: EnvironmentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pool: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request payload for `POST /infra/v1/environments`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnvironmentRequest {
    pub name: String,
    #[serde(default)]
    pub driver: Option<DriverKind>,
    #[serde(default)]
    pub allocation_mode: Option<SessionAllocationMode>,
    #[serde(default)]
    pub image_or_template: Option<String>,
    #[serde(default)]
    pub config: Value,
}

/// Tenant-scoped session record running on an Infra environment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InfraSession {
    pub id: String,
    pub tenant_id: String,
    pub environment_id: String,
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Request payload for `POST /infra/v1/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub name: String,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
}

/// Supported host power / UPS management actions (`POST /infra/v1/power/{action}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Drain,
    Reboot,
    Shutdown,
    Wol,
    UpsTest,
}

impl std::str::FromStr for PowerAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "drain" => Ok(Self::Drain),
            "reboot" => Ok(Self::Reboot),
            "shutdown" => Ok(Self::Shutdown),
            "wol" => Ok(Self::Wol),
            "ups_test" | "ups-test" => Ok(Self::UpsTest),
            other => Err(format!("unsupported power action '{other}'")),
        }
    }
}

/// Optional JSON body for `POST /infra/v1/power/{action}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PowerActionRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub target_mac: Option<String>,
    /// When true, computes the action/drain plan without invoking OS reboot/shutdown commands.
    #[serde(default)]
    pub dry_run: bool,
}

/// Result returned by `POST /infra/v1/power/{action}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerActionResult {
    pub action: PowerAction,
    pub accepted: bool,
    pub dry_run: bool,
    pub message: String,
    pub steps: Vec<String>,
    pub executed_at: DateTime<Utc>,
}

/// Automated drain plan emitted by the UPS & power policy evaluator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainPlan {
    pub should_drain: bool,
    pub should_shutdown: bool,
    pub severity: HealthState,
    pub reasons: Vec<String>,
    pub steps: Vec<String>,
    pub grace_secs: u64,
}

/// Authenticated caller context resolved by auth middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant_id: String,
    pub is_admin: bool,
    pub auth_mode: InfraAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Optional JWT expiration timestamp (Unix seconds) used to close long-lived SSE streams upon expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
}

/// Request payload for `POST /infra/v1/update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateRequest {
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub release_url: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Client/Desktop/Android version that pinged this update check.
    #[serde(default)]
    pub requested_by_client_version: Option<String>,
    /// Automatically restart `ae-infra` after atomic binary swap succeeds.
    #[serde(default = "default_true")]
    pub auto_restart: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// Response returned by `POST /infra/v1/update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateResponse {
    pub current_version: String,
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    pub binary_path: String,
    pub status: String,
    #[serde(default)]
    pub updated: bool,
    #[serde(default)]
    pub restart_scheduled: bool,
    pub rollback_supported: bool,
    pub message: String,
    pub checked_at: DateTime<Utc>,
}

/// Server-Sent Event payload streamed by `GET /infra/v1/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfraEvent {
    pub id: String,
    pub event_type: String,
    /// Optional owning tenant (`None` for global/host telemetry events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub payload: Value,
    pub timestamp: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infra_config_toml_roundtrip() {
        let cfg = InfraConfig {
            infra_id: "infra-homelab-1".into(),
            name: "Homelab Node".into(),
            kind: InfraKind::ControlPlane,
            bind: "0.0.0.0:8430".into(),
            public_url: None,
            allowed_cors_origins: vec![],
            auth: InfraAuthConfig {
                mode: InfraAuthMode::Oidc,
                pairing_token: None,
                pairing_token_env: None,
                oidc: Some(InfraOidcConfig {
                    issuer_url: "https://auth.example.com".into(),
                    client_id: "ae-infra".into(),
                    audience: Some("ae-infra-api".into()),
                    admin_groups: vec!["infra-admins".into()],
                    admin_subjects: vec![],
                    admin_emails: vec!["admin@example.com".into()],
                    allowed_subjects: vec![],
                    allowed_emails: vec!["member@example.com".into()],
                    trusted_providers: vec![],
                    allow_github_oauth: false,
                    github_client_id: None,
                    github_client_secret: None,
                    github_client_secret_env: None,
                    allow_unverified_github_pat: false,
                    jwks_uri: None,
                    hs256_secret_env: None,
                    hs256_secret: None,
                    allow_open_idp_tenants: false,
                }),
            },
            monitoring: MonitoringConfig::default(),
            power_policy: PowerPolicyConfig::default(),
            provisioner: ProvisionerConfig {
                default_driver: DriverKind::Proxmox,
                default_allocation_mode: SessionAllocationMode::VmPerSession,
                max_envs_per_tenant: 8,
                local: Some(LocalDriverConfig::default()),
                docker: Some(DockerDriverConfig::default()),
                proxmox: Some(ProxmoxDriverConfig {
                    api_url: "https://pve.lan:8006/api2/json".into(),
                    node: "pve".into(),
                    template_vmid: Some(9100),
                    ..Default::default()
                }),
                digitalocean: None,
                cloud_vm: None,
                ssh_pool: None,
            },
            update_policy: InfraUpdatePolicy::default(),
        };

        let json = serde_json::to_string(&cfg).expect("serialize json");
        let parsed: InfraConfig = serde_json::from_str(&json).expect("deserialize json");
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.provisioner.enabled_drivers().len(), 3);
    }

    #[test]
    fn power_action_parses_variants() {
        assert_eq!("drain".parse::<PowerAction>().unwrap(), PowerAction::Drain);
        assert_eq!(
            "ups_test".parse::<PowerAction>().unwrap(),
            PowerAction::UpsTest
        );
        assert_eq!(
            "ups-test".parse::<PowerAction>().unwrap(),
            PowerAction::UpsTest
        );
        assert!("invalid".parse::<PowerAction>().is_err());
    }
}
