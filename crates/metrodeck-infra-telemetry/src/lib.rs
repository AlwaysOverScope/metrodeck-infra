pub mod host;
pub mod power_policy;
pub mod ups;

use std::fs;
use std::path::Path;

use metrodeck_infra_protocol::{
    HealthState, HostTelemetrySnapshot, MonitoringConfig, PowerPolicyConfig,
};
use chrono::Utc;

pub use host::{
    CpuStatSample, DiskUsage, HostMetricsReader, MemInfo, ThermalReading, derive_host_health,
    parse_df_kp, parse_loadavg, parse_meminfo, parse_nvidia_smi_csv, parse_proc_stat,
    parse_thermal_temp_c, parse_uptime, probe_nvidia_gpus, read_disk_usage, read_hostname,
    read_thermal_zones,
};
pub use power_policy::evaluate_power_policy;
pub use ups::{
    collect_ups_telemetry, derive_ups_health, parse_upsc_output, validate_ups_name,
    validate_upsc_bin,
};

/// Unified telemetry collector combining Linux procfs/sysfs, disk, NVIDIA GPU, and NUT UPS probes.
pub struct TelemetryCollector {
    host_reader: HostMetricsReader,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        Self {
            host_reader: HostMetricsReader::new(),
        }
    }

    /// Collect a complete `HostTelemetrySnapshot` with graceful fallbacks on any OS.
    pub async fn collect(
        &self,
        infra_id: &str,
        monitoring: &MonitoringConfig,
        power_policy: &PowerPolicyConfig,
    ) -> HostTelemetrySnapshot {
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        let hostname = read_hostname();
        let mem = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| parse_meminfo(&s));
        let load_avg = fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| parse_loadavg(&s));
        let uptime_sec = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| parse_uptime(&s));
        let cpu_usage_pct = self
            .host_reader
            .read_cpu_usage_pct(load_avg.as_ref(), cpu_cores);
        let disk = read_disk_usage(&monitoring.disk_mount_path);
        let thermal_zones = read_thermal_zones(Path::new("/sys/class/thermal"));
        let temperature_c = thermal_zones.iter().map(|z| z.temp_c).reduce(f64::max);

        let gpus = if monitoring.enable_gpu {
            probe_nvidia_gpus().await
        } else {
            Vec::new()
        };

        let ups = if monitoring.enable_ups {
            if let Some(ups_name) = monitoring
                .nut_ups_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                match collect_ups_telemetry(&monitoring.upsc_bin, ups_name).await {
                    Ok(reading) => Some(reading),
                    Err(err) => {
                        tracing::debug!(ups = ups_name, error = %err, "NUT upsc probe unavailable");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let host_health = derive_host_health(
            cpu_usage_pct,
            mem.as_ref().map(|m| m.used_mb),
            mem.as_ref().map(|m| m.total_mb),
            temperature_c,
            monitoring.temp_warn_c,
            monitoring.temp_critical_c,
        );

        let mut health = host_health;
        let mut alerts = Vec::new();
        if let Some(t) = temperature_c {
            if t >= monitoring.temp_critical_c {
                alerts.push(format!("Critical host temperature: {t:.1}°C"));
            } else if t >= monitoring.temp_warn_c {
                alerts.push(format!("Elevated host temperature: {t:.1}°C"));
            }
        }

        if let Some(ref u) = ups {
            health = worse_health(health, u.health);
        }

        let mut snapshot = HostTelemetrySnapshot {
            infra_id: infra_id.to_string(),
            hostname,
            health,
            cpu_usage_pct,
            cpu_cores,
            memory_used_mb: mem.as_ref().map(|m| m.used_mb),
            memory_total_mb: mem.as_ref().map(|m| m.total_mb),
            disk_used_gb: disk.as_ref().map(|d| d.used_gb),
            disk_total_gb: disk.as_ref().map(|d| d.total_gb),
            load_avg,
            temperature_c,
            uptime_sec,
            gpus,
            ups,
            alerts,
            observed_at: Utc::now(),
        };

        let drain_plan = evaluate_power_policy(&snapshot, power_policy);
        if !drain_plan.reasons.is_empty() {
            snapshot.alerts.extend(drain_plan.reasons);
            snapshot.health = worse_health(snapshot.health, drain_plan.severity);
        }

        snapshot
    }
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn worse_health(a: HealthState, b: HealthState) -> HealthState {
    fn rank(h: HealthState) -> u8 {
        match h {
            HealthState::Unknown => 0,
            HealthState::Healthy => 1,
            HealthState::Warning => 2,
            HealthState::Critical => 3,
            HealthState::Offline => 4,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collects_host_snapshot_gracefully() {
        let collector = TelemetryCollector::new();
        let snap = collector
            .collect(
                "infra-test",
                &MonitoringConfig {
                    enable_gpu: false,
                    enable_ups: false,
                    ..Default::default()
                },
                &PowerPolicyConfig::default(),
            )
            .await;

        assert_eq!(snap.infra_id, "infra-test");
        assert!(snap.cpu_cores >= 1);
        assert!(!snap.hostname.is_empty());
    }
}
