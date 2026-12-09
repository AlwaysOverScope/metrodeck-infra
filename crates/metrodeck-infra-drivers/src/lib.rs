pub mod cloud_vm;
pub mod digitalocean;
pub mod docker;
pub mod local;
pub mod proxmox;
pub mod ssh_pool;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::Arc;

use metrodeck_infra_protocol::{
    ComputeEnvironment, DriverKind, EnvironmentStatus, LocalDriverConfig, ProvisionerConfig,
    SessionAllocationMode,
};
use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

pub use cloud_vm::CloudVmDriver;
pub use digitalocean::DigitalOceanDriver;
pub use docker::DockerDriver;
pub use local::LocalDriver;
pub use proxmox::ProxmoxDriver;
pub use ssh_pool::SshPoolDriver;

#[derive(Debug, Error)]
pub enum DriverError {
    #[error("driver configuration error: {0}")]
    Config(String),
    #[error("driver HTTP error: {0}")]
    Http(String),
    #[error("driver command failed: {0}")]
    Command(String),
    #[error("driver '{0}' is not enabled on this infra")]
    NotEnabled(DriverKind),
    #[error("driver provision failed and orphan cleanup failed: {message}")]
    OrphanPending {
        message: String,
        endpoint: Option<String>,
        resource_pool: Option<String>,
        metadata: std::collections::BTreeMap<String, Value>,
    },
}

pub type DriverResult<T> = Result<T, DriverError>;

/// Uniform provisioning request handed to a `ComputeDriver`.
#[derive(Debug, Clone)]
pub struct ProvisionRequest {
    pub env_id: String,
    pub tenant_id: String,
    pub name: String,
    pub allocation_mode: SessionAllocationMode,
    pub image_or_template: Option<String>,
    pub config: Value,
    pub is_admin: bool,
}

/// Uniform trait implemented by every compute backend in `ae-infra`.
#[async_trait]
pub trait ComputeDriver: Send + Sync {
    fn kind(&self) -> DriverKind;
    async fn provision(&self, req: &ProvisionRequest) -> DriverResult<ComputeEnvironment>;
    async fn start(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment>;
    async fn stop(&self, env: &ComputeEnvironment) -> DriverResult<ComputeEnvironment>;
    async fn destroy(&self, env: &ComputeEnvironment) -> DriverResult<()>;
    async fn status(&self, env: &ComputeEnvironment) -> DriverResult<EnvironmentStatus>;
}

/// Sanitize a `tenant_id` into a collision-resistant Proxmox pool / Docker network / cloud tag
/// name (`<prefix>-<sanitized_prefix>-<sha256_8hex>`).
pub fn tenant_pool_name(prefix: &str, tenant_id: &str) -> String {
    let clean: String = tenant_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    let truncated = if trimmed.is_empty() {
        "default"
    } else {
        &trimmed[..trimmed.len().min(32)]
    }
    .trim_end_matches('-');
    let suffix = if truncated.is_empty() {
        "default"
    } else {
        truncated
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, tenant_id.as_bytes());
    let mut hash8 = String::with_capacity(8);
    for b in &digest.as_ref()[..4] {
        hash8.push_str(&format!("{b:02x}"));
    }
    format!("{}-{suffix}-{hash8}", prefix.trim_end_matches('-'))
}

/// Validate a systemd `.service` unit name (`^[A-Za-z0-9@._-]+\.service$`, no leading `-` or `.`, no `..`).
pub fn validate_systemd_unit(unit: &str) -> DriverResult<()> {
    let u = unit.trim();
    if u.is_empty() || u.len() > 128 {
        return Err(DriverError::Config(
            "systemd_unit must be 1..=128 characters".into(),
        ));
    }
    if !u.ends_with(".service") || u.len() == ".service".len() {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' must end with '.service'"
        )));
    }
    if u.starts_with('-') || u.starts_with('.') || u.contains("..") {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' has invalid leading character or '..'"
        )));
    }
    if !u
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
    {
        return Err(DriverError::Config(format!(
            "systemd_unit '{u}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate container runtime binary name (`"docker"` or `"podman"`).
pub fn validate_docker_runtime(runtime: &str) -> DriverResult<&'static str> {
    match runtime.trim() {
        "docker" => Ok("docker"),
        "podman" => Ok("podman"),
        other => Err(DriverError::Config(format!(
            "unsupported container runtime '{other}' (allowed: 'docker', 'podman')"
        ))),
    }
}

/// Validate an SSH pool target against `^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+$` (no leading `-`).
pub fn validate_ssh_target(target: &str) -> DriverResult<()> {
    let t = target.trim();
    if t.is_empty() || t.len() > 255 {
        return Err(DriverError::Config(
            "ssh_target must be 1..=255 characters".into(),
        ));
    }
    if t.starts_with('-') {
        return Err(DriverError::Config(format!(
            "ssh_target '{t}' must not start with '-'"
        )));
    }
    let (user_opt, host) = match t.split_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, t),
    };
    if let Some(user) = user_opt {
        if user.is_empty()
            || user.starts_with('-')
            || !user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(DriverError::Config(format!(
                "ssh_target '{t}' has invalid user component"
            )));
        }
    }
    if host.is_empty()
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(DriverError::Config(format!(
            "ssh_target '{t}' has invalid host component"
        )));
    }
    Ok(())
}

/// Validate a Proxmox node name (`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`).
pub fn validate_proxmox_node(node: &str) -> DriverResult<()> {
    let bytes = node.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' must be 1..=63 characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || node.contains("..") {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' contains invalid leading character or '..'"
        )));
    }
    if !node
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(DriverError::Config(format!(
            "proxmox node '{node}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate a Proxmox VM type (`"qemu"` or `"lxc"`).
pub fn validate_proxmox_vm_type(vm_type: &str) -> DriverResult<&'static str> {
    match vm_type {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        other => Err(DriverError::Config(format!(
            "proxmox vm_type '{other}' must be 'qemu' or 'lxc'"
        ))),
    }
}

/// Validate a Proxmox VMID (`100..=999_999_999`).
pub fn validate_proxmox_vmid(vmid: u64) -> DriverResult<u64> {
    if (100..=999_999_999).contains(&vmid) {
        Ok(vmid)
    } else {
        Err(DriverError::Config(format!(
            "proxmox vmid {vmid} out of valid range 100..=999999999"
        )))
    }
}

/// Validate a DNS-label safe name (`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`).
pub fn validate_dns_label(name: &str) -> DriverResult<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(DriverError::Config(format!(
            "name '{name}' must be 1..=63 characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(DriverError::Config(format!(
            "name '{name}' must start and end with an ASCII alphanumeric character"
        )));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(DriverError::Config(format!(
            "name '{name}' must contain only ASCII alphanumerics and '-'"
        )));
    }
    Ok(())
}

/// Validate a loopback-only HTTP(S) URL (`http(s)://127.0.0.1[:port]` or `http(s)://[::1][:port]`).
pub fn validate_loopback_http_url(raw: &str) -> DriverResult<()> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| DriverError::Config(format!("invalid loopback endpoint URL '{raw}': {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(DriverError::Config(format!(
                "lockai_endpoint scheme '{other}' must be http or https"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DriverError::Config(
            "lockai_endpoint must not contain embedded credentials".into(),
        ));
    }
    let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1") | Some("[::1]"));
    if !is_loopback {
        return Err(DriverError::Config(format!(
            "lockai_endpoint '{raw}' must target loopback 127.0.0.1 or [::1]"
        )));
    }
    Ok(())
}

/// Extract an embedded IPv4 address from IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible,
/// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), or 6to4 (`2002::/16`) IPv6 addresses.
pub fn unwrap_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // IPv4-compatible ::a.b.c.d (excluding :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let o = v6.octets();
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let o = v6.octets();
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // NAT64 local-use prefix 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        let o = v6.octets();
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // 6to4 2002::/16
    if segs[0] == 0x2002 {
        let o = v6.octets();
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

fn is_forbidden_ipv4(v4: Ipv4Addr, allow_private_lan: bool) -> bool {
    let o = v4.octets();
    // Always block: 0.0.0.0/8 (unspecified), 127.0.0.0/8 (loopback),
    // 169.254.0.0/16 (link-local / cloud IMDS), multicast, broadcast, reserved (>=240).
    if o[0] == 0
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] >= 240
    {
        return true;
    }
    if !allow_private_lan {
        // Block RFC1918 private + CGNAT 100.64.0.0/10
        if v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64) {
            return true;
        }
    }
    false
}

/// Returns `true` if `ip` must be blocked as an SSRF target.
///
/// Always blocks loopback, unspecified, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`,
/// `fd00:ec2::/32`), multicast/broadcast, Teredo, and IPv4-mapped / NAT64 / 6to4 encodings of those ranges.
/// When `allow_private_lan` is `false`, also blocks RFC1918, CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`).
pub fn is_forbidden_ip(ip: IpAddr, allow_private_lan: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4, allow_private_lan),
        IpAddr::V6(v6) => {
            if let Some(embedded) = unwrap_embedded_ipv4(v6) {
                return is_forbidden_ipv4(embedded, allow_private_lan);
            }
            let segs = v6.segments();
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] == 0x2001 && segs[1] == 0x0000) // Teredo
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2) // AWS IPv6 IMDS fd00:ec2::/32
            {
                return true;
            }
            if !allow_private_lan && (segs[0] & 0xfe00) == 0xfc00 {
                // ULA fc00::/7
                return true;
            }
            false
        }
    }
}

fn parse_literal_ip(host: &str) -> Option<IpAddr> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.parse::<IpAddr>().ok()
}

/// Syntactic HTTPS + SSRF host check (does not perform DNS resolution).
pub fn validate_https_url_ssrf(raw: &str, allow_private_lan: bool) -> DriverResult<reqwest::Url> {
    let trimmed = raw.trim();
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| DriverError::Config(format!("invalid URL '{trimmed}': {e}")))?;
    if url.scheme() != "https" {
        return Err(DriverError::Config(format!(
            "URL '{trimmed}' must use https://"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::Config(
            "URL must not contain embedded credentials".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| DriverError::Config(format!("URL '{trimmed}' missing host")))?;
    let host_clean = host.trim_end_matches('.').to_ascii_lowercase();
    if host_clean.is_empty()
        || host_clean == "localhost"
        || host_clean.ends_with(".localhost")
    {
        return Err(DriverError::Config(format!(
            "URL '{trimmed}' targets forbidden loopback host '{host}'"
        )));
    }
    if let Some(ip) = parse_literal_ip(&host_clean) {
        if is_forbidden_ip(ip, allow_private_lan) {
            return Err(DriverError::Config(format!(
                "URL '{trimmed}' targets forbidden IP address {ip}"
            )));
        }
    }
    Ok(url)
}

/// Async HTTPS + SSRF validation including DNS resolution of the host.
pub async fn validate_and_resolve_https_url(
    raw: &str,
    allow_private_lan: bool,
) -> DriverResult<reqwest::Url> {
    let url = validate_https_url_ssrf(raw, allow_private_lan)?;
    let host = url
        .host_str()
        .ok_or_else(|| DriverError::Config("URL missing host".into()))?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let port = url.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_forbidden_ip(ip, allow_private_lan) {
            return Err(DriverError::Config(format!(
                "URL '{}' targets forbidden IP address {ip}",
                raw.trim()
            )));
        }
        return Ok(url);
    }

    let addrs: Vec<_> = tokio::net::lookup_host((unbracketed, port))
        .await
        .map_err(|e| {
            DriverError::Http(format!("DNS resolution failed for '{unbracketed}': {e}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(DriverError::Http(format!(
            "DNS resolution returned no addresses for '{unbracketed}'"
        )));
    }
    for addr in addrs {
        if is_forbidden_ip(addr.ip(), allow_private_lan) {
            return Err(DriverError::Config(format!(
                "URL '{}' resolved to forbidden IP address {}",
                raw.trim(),
                addr.ip()
            )));
        }
    }
    Ok(url)
}

/// Synchronous HTTPS + SSRF + DNS check (used inside `reqwest::redirect::Policy::custom`).
pub fn validate_https_url_sync_dns(
    raw: &str,
    allow_private_lan: bool,
) -> DriverResult<reqwest::Url> {
    let url = validate_https_url_ssrf(raw, allow_private_lan)?;
    let host = url
        .host_str()
        .ok_or_else(|| DriverError::Config("URL missing host".into()))?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let port = url.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_forbidden_ip(ip, allow_private_lan) {
            return Err(DriverError::Config(format!(
                "URL '{}' targets forbidden IP address {ip}",
                raw.trim()
            )));
        }
        return Ok(url);
    }

    let addrs: Vec<_> = (unbracketed, port)
        .to_socket_addrs()
        .map_err(|e| DriverError::Http(format!("DNS resolution failed for '{unbracketed}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DriverError::Http(format!(
            "DNS resolution returned no addresses for '{unbracketed}'"
        )));
    }
    for addr in addrs {
        if is_forbidden_ip(addr.ip(), allow_private_lan) {
            return Err(DriverError::Config(format!(
                "URL '{}' resolved to forbidden IP address {}",
                raw.trim(),
                addr.ip()
            )));
        }
    }
    Ok(url)
}

/// Custom `reqwest::dns::Resolve` wrapper that validates every resolved IP against `is_forbidden_ip`
/// right before reqwest opens a TCP connection, eliminating DNS-rebinding TOCTOU races.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeDnsResolver {
    allow_private_lan: bool,
}

impl SsrfSafeDnsResolver {
    pub fn new(allow_private_lan: bool) -> Self {
        Self { allow_private_lan }
    }

    pub async fn resolve_host_checked(
        &self,
        host: &str,
    ) -> Result<Vec<std::net::SocketAddr>, std::io::Error> {
        let host_clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host_clean.is_empty()
            || host_clean == "localhost"
            || host_clean.ends_with(".localhost")
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("DNS resolution rejected forbidden loopback host '{host}'"),
            ));
        }
        let unbracketed = host_clean
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host_clean);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if is_forbidden_ip(ip, self.allow_private_lan) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("DNS resolution rejected forbidden IP address {ip}"),
                ));
            }
            return Ok(vec![std::net::SocketAddr::new(ip, 0)]);
        }

        let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((unbracketed, 0))
            .await?
            .collect();
        if resolved.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("DNS resolution returned no addresses for '{host}'"),
            ));
        }
        for addr in &resolved {
            if is_forbidden_ip(addr.ip(), self.allow_private_lan) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "host '{host}' resolved to forbidden IP address {}",
                        addr.ip()
                    ),
                ));
            }
        }
        Ok(resolved)
    }
}

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = *self;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolver
                .resolve_host_checked(&host)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Validate `provisioner.digitalocean.api_url`: must be HTTPS targeting `api.digitalocean.com`.
pub fn validate_digitalocean_api_url(raw: &str) -> DriverResult<reqwest::Url> {
    let url = validate_https_url_ssrf(raw, false)?;
    let host = url
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    if host != "api.digitalocean.com" {
        return Err(DriverError::Config(format!(
            "digitalocean.api_url host '{host}' must be 'api.digitalocean.com'"
        )));
    }
    if let Some(port) = url.port() {
        if port != 443 {
            return Err(DriverError::Config(format!(
                "digitalocean.api_url port {port} is not allowed (must be 443)"
            )));
        }
    }
    Ok(url)
}

/// Registry of active compute drivers constructed from `ProvisionerConfig`.
pub struct DriverRegistry {
    drivers: HashMap<DriverKind, Arc<dyn ComputeDriver>>,
}

impl DriverRegistry {
    pub fn from_config(cfg: &ProvisionerConfig) -> Self {
        let mut drivers: HashMap<DriverKind, Arc<dyn ComputeDriver>> = HashMap::new();

        // Always register LocalDriver if configured or selected as default.
        if let Some(local_cfg) = &cfg.local {
            drivers.insert(
                DriverKind::Local,
                Arc::new(LocalDriver::new(local_cfg.clone())),
            );
        } else if cfg.default_driver == DriverKind::Local {
            drivers.insert(
                DriverKind::Local,
                Arc::new(LocalDriver::new(LocalDriverConfig::default())),
            );
        }

        if let Some(docker_cfg) = &cfg.docker {
            drivers.insert(
                DriverKind::Docker,
                Arc::new(DockerDriver::new(docker_cfg.clone())),
            );
        }
        if let Some(pve_cfg) = &cfg.proxmox {
            drivers.insert(
                DriverKind::Proxmox,
                Arc::new(ProxmoxDriver::new(pve_cfg.clone())),
            );
        }
        if let Some(do_cfg) = &cfg.digitalocean {
            drivers.insert(
                DriverKind::Digitalocean,
                Arc::new(DigitalOceanDriver::new(do_cfg.clone())),
            );
        }
        if let Some(cloud_cfg) = &cfg.cloud_vm {
            drivers.insert(
                DriverKind::CloudVm,
                Arc::new(CloudVmDriver::new(cloud_cfg.clone())),
            );
        }
        if let Some(ssh_cfg) = &cfg.ssh_pool {
            drivers.insert(
                DriverKind::SshPool,
                Arc::new(SshPoolDriver::new(ssh_cfg.clone())),
            );
        }

        Self { drivers }
    }

    pub fn get(&self, kind: DriverKind) -> DriverResult<Arc<dyn ComputeDriver>> {
        self.drivers
            .get(&kind)
            .cloned()
            .ok_or(DriverError::NotEnabled(kind))
    }

    pub fn register(&mut self, driver: Arc<dyn ComputeDriver>) {
        self.drivers.insert(driver.kind(), driver);
    }

    pub fn enabled_kinds(&self) -> Vec<DriverKind> {
        let mut kinds: Vec<DriverKind> = self.drivers.keys().copied().collect();
        kinds.sort_by_key(|k| k.to_string());
        kinds
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::CloudVmDriverConfig;
    use serde_json::json;

    #[test]
    fn sanitizes_tenant_pool_names_with_deterministic_hash_and_no_collisions() {
        let auth0_pool = tenant_pool_name("ae-tenant", "auth0|Alice.Smith@Example.com");
        assert!(auth0_pool.starts_with("ae-tenant-auth0-alice-smith-example-com-"));
        assert_eq!(auth0_pool, tenant_pool_name("ae-tenant", "auth0|Alice.Smith@Example.com"));
        // 8-hex-char SHA-256 suffix
        let suffix = auth0_pool.rsplit('-').next().unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));

        let user42_pool = tenant_pool_name("ae-tenant", "user-42");
        assert!(user42_pool.starts_with("ae-tenant-user-42-"));

        // Punctuation-distinct tenant IDs must never collide
        let p_dot = tenant_pool_name("ae-tenant", "alice.smith");
        let p_under = tenant_pool_name("ae-tenant", "alice_smith");
        let p_dash = tenant_pool_name("ae-tenant", "alice-smith");
        assert_ne!(p_dot, p_under);
        assert_ne!(p_dot, p_dash);
        assert_ne!(p_under, p_dash);

        // Long tenant IDs sharing the same 32-char prefix must never collide
        let long_a = tenant_pool_name(
            "ae-tenant",
            "very-long-tenant-identifier-prefix-0001",
        );
        let long_b = tenant_pool_name(
            "ae-tenant",
            "very-long-tenant-identifier-prefix-0002",
        );
        assert_ne!(long_a, long_b);
        assert!(long_a.len() <= 63);
        assert!(long_b.len() <= 63);
    }

    #[tokio::test]
    async fn local_and_cloud_vm_drivers_provision_and_destroy() {
        let cfg = ProvisionerConfig {
            default_driver: DriverKind::Local,
            default_allocation_mode: SessionAllocationMode::SharedHost,
            local: Some(LocalDriverConfig::default()),
            cloud_vm: Some(CloudVmDriverConfig::default()),
            ..Default::default()
        };
        let registry = DriverRegistry::from_config(&cfg);

        let local = registry.get(DriverKind::Local).unwrap();
        let env = local
            .provision(&ProvisionRequest {
                env_id: "env-1".into(),
                tenant_id: "tenant-a".into(),
                name: "dev-box".into(),
                allocation_mode: SessionAllocationMode::SharedHost,
                image_or_template: None,
                config: json!({}),
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(env.tenant_id, "tenant-a");
        assert_eq!(
            env.resource_pool.as_deref(),
            Some(tenant_pool_name("ae-tenant", "tenant-a").as_str())
        );
        assert_eq!(env.status, EnvironmentStatus::Running);
        assert_eq!(local.status(&env).await.unwrap(), EnvironmentStatus::Running);
        local.destroy(&env).await.unwrap();

        let cloud = registry.get(DriverKind::CloudVm).unwrap();
        let vm = cloud
            .provision(&ProvisionRequest {
                env_id: "env-2".into(),
                tenant_id: "tenant-b".into(),
                name: "ephemeral-vm".into(),
                allocation_mode: SessionAllocationMode::VmPerSession,
                image_or_template: None,
                config: json!({}),
                is_admin: false,
            })
            .await
            .unwrap();
        assert_eq!(vm.driver, DriverKind::CloudVm);
        assert_eq!(
            vm.resource_pool.as_deref(),
            Some(tenant_pool_name("ae-tenant", "tenant-b").as_str())
        );
        cloud.destroy(&vm).await.unwrap();
    }

    #[test]
    fn ssrf_validator_blocks_metadata_loopback_ipv4_mapped_and_nat64() {
        for bad in [
            "http://example.com/api",
            "https://127.0.0.1/api",
            "https://localhost/api",
            "https://sub.localhost/api",
            "https://0.0.0.0/api",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/api",
            "https://[::]/api",
            "https://[::ffff:169.254.169.254]/latest/meta-data",
            "https://[::ffff:127.0.0.1]/admin",
            "https://[64:ff9b::169.254.169.254]/latest/meta-data",
            "https://[64:ff9b:1::127.0.0.1]/admin",
            "https://[fe80::1]/api",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://user:pass@example.com/api",
        ] {
            assert!(
                validate_https_url_ssrf(bad, true).is_err(),
                "expected {bad} to be rejected even when allow_private_lan=true"
            );
            assert!(
                validate_https_url_ssrf(bad, false).is_err(),
                "expected {bad} to be rejected when allow_private_lan=false"
            );
        }

        // Private LAN allowed only when allow_private_lan=true
        assert!(validate_https_url_ssrf("https://192.168.1.50:8006/api2/json", true).is_ok());
        assert!(validate_https_url_ssrf("https://192.168.1.50:8006/api2/json", false).is_err());
        assert!(validate_https_url_ssrf("https://10.0.0.5/api", false).is_err());
        assert!(validate_https_url_ssrf("https://[fc00::1]/api", false).is_err());
        assert!(validate_https_url_ssrf("https://[::ffff:10.0.0.1]/api", false).is_err());
        assert!(validate_https_url_ssrf("https://[64:ff9b::10.0.0.1]/api", false).is_err());

        // DigitalOcean API URL restricted to api.digitalocean.com
        assert!(validate_digitalocean_api_url("https://api.digitalocean.com/v2").is_ok());
        assert!(validate_digitalocean_api_url("https://evil.example.com/v2").is_err());
        assert!(validate_digitalocean_api_url("http://api.digitalocean.com/v2").is_err());
    }

    #[tokio::test]
    async fn ssrf_safe_dns_resolver_rejects_loopback_metadata_and_private_ips() {
        let strict = SsrfSafeDnsResolver::new(false);
        for bad in [
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "10.0.0.1",
            "192.168.1.5",
        ] {
            let err = strict.resolve_host_checked(bad).await.unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected strict resolver to reject '{bad}'"
            );
        }

        // Public IP literal is accepted
        let ok = strict.resolve_host_checked("93.184.216.34").await.unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].ip().to_string(), "93.184.216.34");

        // Private LAN resolver allows RFC1918 but still blocks loopback & metadata
        let lan = SsrfSafeDnsResolver::new(true);
        assert!(lan.resolve_host_checked("192.168.1.50").await.is_ok());
        assert!(lan.resolve_host_checked("169.254.169.254").await.is_err());
        assert!(lan.resolve_host_checked("localhost").await.is_err());
    }
}
