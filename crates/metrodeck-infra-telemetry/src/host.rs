use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use metrodeck_infra_protocol::{GpuTelemetry, HealthState, LoadAvg};
use tokio::process::Command;

const SUBPROCESS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Parsed aggregate CPU ticks from the `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStatSample {
    pub idle: u64,
    pub total: u64,
}

impl CpuStatSample {
    /// Compute CPU utilization percentage (0.0..=100.0) from two `/proc/stat` snapshots.
    pub fn delta_usage_pct(prev: Self, curr: Self) -> Option<f64> {
        let total_delta = curr.total.saturating_sub(prev.total);
        if total_delta == 0 {
            return None;
        }
        let idle_delta = curr.idle.saturating_sub(prev.idle);
        let active_delta = total_delta.saturating_sub(idle_delta);
        let pct = (active_delta as f64 / total_delta as f64) * 100.0;
        Some(((pct.clamp(0.0, 100.0)) * 10.0).round() / 10.0)
    }
}

/// Parsed memory metrics from `/proc/meminfo` (in MiB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemInfo {
    pub total_mb: u64,
    pub available_mb: u64,
    pub used_mb: u64,
}

/// Parsed disk metrics in GiB.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskUsage {
    pub used_gb: f64,
    pub total_gb: f64,
}

/// Single thermal zone reading from `/sys/class/thermal/thermal_zone*`.
#[derive(Debug, Clone, PartialEq)]
pub struct ThermalReading {
    pub zone: String,
    pub kind: String,
    pub temp_c: f64,
}

/// Stateful Linux/cross-platform host metrics reader.
pub struct HostMetricsReader {
    last_cpu: Mutex<Option<CpuStatSample>>,
}

impl HostMetricsReader {
    pub fn new() -> Self {
        let initial = fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_proc_stat(&s));
        Self {
            last_cpu: Mutex::new(initial),
        }
    }

    pub fn read_cpu_usage_pct(&self, load_avg: Option<&LoadAvg>, cpu_cores: usize) -> Option<f64> {
        if let Ok(raw) = fs::read_to_string("/proc/stat") {
            if let Some(curr) = parse_proc_stat(&raw) {
                if let Ok(mut guard) = self.last_cpu.lock() {
                    let delta = guard.and_then(|prev| CpuStatSample::delta_usage_pct(prev, curr));
                    *guard = Some(curr);
                    if delta.is_some() {
                        return delta;
                    }
                }
            }
        }
        // Graceful fallback to 1-minute load average normalized by core count.
        load_avg.map(|l| {
            let pct = (l.one / cpu_cores.max(1) as f64) * 100.0;
            ((pct.clamp(0.0, 100.0)) * 10.0).round() / 10.0
        })
    }
}

impl Default for HostMetricsReader {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse aggregate CPU jiffies from `/proc/stat`.
///
/// Format: `cpu  user nice system idle iowait irq softirq steal guest guest_nice`
pub fn parse_proc_stat(contents: &str) -> Option<CpuStatSample> {
    let first_cpu = contents.lines().find(|line| {
        let mut parts = line.split_whitespace();
        parts.next() == Some("cpu")
    })?;

    let values: Vec<u64> = first_cpu
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();

    if values.len() < 4 {
        return None;
    }

    let idle = values[3].saturating_add(*values.get(4).unwrap_or(&0));
    let total = values.iter().copied().fold(0u64, u64::saturating_add);
    Some(CpuStatSample { idle, total })
}

/// Parse `/proc/meminfo` into total/available/used MiB.
pub fn parse_meminfo(contents: &str) -> Option<MemInfo> {
    let mut values_kb: BTreeMap<&str, u64> = BTreeMap::new();
    for line in contents.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let kb = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok());
        if let Some(val) = kb {
            values_kb.insert(key.trim(), val);
        }
    }

    let total_kb = *values_kb.get("MemTotal")?;
    let available_kb = values_kb.get("MemAvailable").copied().unwrap_or_else(|| {
        let free = values_kb.get("MemFree").copied().unwrap_or(0);
        let buffers = values_kb.get("Buffers").copied().unwrap_or(0);
        let cached = values_kb.get("Cached").copied().unwrap_or(0);
        free.saturating_add(buffers).saturating_add(cached)
    });

    let used_kb = total_kb.saturating_sub(available_kb);
    Some(MemInfo {
        total_mb: total_kb / 1024,
        available_mb: available_kb / 1024,
        used_mb: used_kb / 1024,
    })
}

/// Parse `/proc/loadavg` into 1m, 5m, and 15m load averages.
pub fn parse_loadavg(contents: &str) -> Option<LoadAvg> {
    let mut parts = contents.split_whitespace();
    let one: f64 = parts.next()?.parse().ok()?;
    let five: f64 = parts.next()?.parse().ok()?;
    let fifteen: f64 = parts.next()?.parse().ok()?;
    if !(one.is_finite() && five.is_finite() && fifteen.is_finite()) {
        return None;
    }
    Some(LoadAvg { one, five, fifteen })
}

/// Parse `/proc/uptime` into integer uptime seconds.
pub fn parse_uptime(contents: &str) -> Option<u64> {
    let first = contents.split_whitespace().next()?;
    let secs: f64 = first.parse().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs.floor() as u64)
    } else {
        None
    }
}

/// Parse raw `/sys/class/thermal/thermal_zone*/temp` (millidegrees Celsius or Celsius).
pub fn parse_thermal_temp_c(raw: &str) -> Option<f64> {
    let parsed: f64 = raw.trim().parse().ok()?;
    if !parsed.is_finite() {
        return None;
    }
    let temp_c = if parsed.abs() > 1000.0 {
        parsed / 1000.0
    } else {
        parsed
    };
    if (-50.0..=200.0).contains(&temp_c) {
        Some((temp_c * 10.0).round() / 10.0)
    } else {
        None
    }
}

/// Read all thermal zones under `/sys/class/thermal` (or a custom directory for tests).
pub fn read_thermal_zones(sys_thermal_dir: &Path) -> Vec<ThermalReading> {
    let Ok(entries) = fs::read_dir(sys_thermal_dir) else {
        return Vec::new();
    };
    let mut readings = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("thermal_zone") {
            continue;
        }
        let zone_path = entry.path();
        let Ok(raw_temp) = fs::read_to_string(zone_path.join("temp")) else {
            continue;
        };
        let Some(temp_c) = parse_thermal_temp_c(&raw_temp) else {
            continue;
        };
        let kind = fs::read_to_string(zone_path.join("type"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        readings.push(ThermalReading {
            zone: name,
            kind,
            temp_c,
        });
    }
    readings.sort_by(|a, b| a.zone.cmp(&b.zone));
    readings
}

/// Read disk usage via POSIX `statvfs` (Unix) with `df -kP` fallback.
#[cfg(unix)]
pub fn read_disk_usage(path: &str) -> Option<DiskUsage> {
    let c_path = CString::new(path).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u128
    } else {
        stat.f_bsize as u128
    };
    let total_bytes = (stat.f_blocks as u128).saturating_mul(block_size);
    let avail_bytes = (stat.f_bavail as u128).saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(avail_bytes);
    let gib = 1024.0 * 1024.0 * 1024.0;
    let total_gb = ((total_bytes as f64 / gib) * 10.0).round() / 10.0;
    let used_gb = ((used_bytes as f64 / gib) * 10.0).round() / 10.0;
    Some(DiskUsage { used_gb, total_gb })
}

#[cfg(not(unix))]
pub fn read_disk_usage(_path: &str) -> Option<DiskUsage> {
    None
}

/// Parse `df -kP <path>` output as a portable fallback parser.
pub fn parse_df_kp(raw: &str) -> Option<DiskUsage> {
    let data_line = raw.lines().skip(1).find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kb: f64 = cols[1].parse().ok()?;
    let used_kb: f64 = cols[2].parse().ok()?;
    let gib_in_kb = 1024.0 * 1024.0;
    Some(DiskUsage {
        used_gb: ((used_kb / gib_in_kb) * 10.0).round() / 10.0,
        total_gb: ((total_kb / gib_in_kb) * 10.0).round() / 10.0,
    })
}

/// Parse `nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv,noheader,nounits`.
pub fn parse_nvidia_smi_csv(raw: &str) -> Vec<GpuTelemetry> {
    let mut gpus = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() < 7 {
            continue;
        }
        let Ok(index) = parts[0].parse::<u32>() else {
            continue;
        };
        let parse_opt_f64 = |s: &str| s.parse::<f64>().ok().filter(|v| v.is_finite());
        let parse_opt_u64 = |s: &str| {
            s.parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v.round() as u64)
        };
        gpus.push(GpuTelemetry {
            index,
            name: parts[1].to_string(),
            utilization_pct: parse_opt_f64(parts[2]),
            memory_used_mb: parse_opt_u64(parts[3]),
            memory_total_mb: parse_opt_u64(parts[4]),
            temperature_c: parse_opt_f64(parts[5]),
            power_watts: parse_opt_f64(parts[6]),
        });
    }
    gpus
}

/// Probe NVIDIA GPUs via `nvidia-smi` with graceful fallback and explicit timeout when absent or hung.
pub async fn probe_nvidia_gpus() -> Vec<GpuTelemetry> {
    let mut cmd = Command::new("nvidia-smi");
    cmd.args([
        "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
        "--format=csv,noheader,nounits",
    ])
    .kill_on_drop(true);

    let output = tokio::time::timeout(SUBPROCESS_PROBE_TIMEOUT, cmd.output()).await;

    match output {
        Ok(Ok(out)) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_nvidia_smi_csv(&stdout)
        }
        Ok(Ok(_)) | Ok(Err(_)) => Vec::new(),
        Err(_) => {
            tracing::warn!("nvidia-smi telemetry probe timed out after {:?}", SUBPROCESS_PROBE_TIMEOUT);
            Vec::new()
        }
    }
}

/// Read system hostname with graceful cross-platform fallbacks.
pub fn read_hostname() -> String {
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "localhost".to_string()
}

/// Derive host health state from compute readings and configured thermal thresholds.
pub fn derive_host_health(
    cpu_usage_pct: Option<f64>,
    memory_used_mb: Option<u64>,
    memory_total_mb: Option<u64>,
    temperature_c: Option<f64>,
    temp_warn_c: f64,
    temp_critical_c: f64,
) -> HealthState {
    let mem_pct = match (memory_used_mb, memory_total_mb) {
        (Some(used), Some(total)) if total > 0 => Some((used as f64 / total as f64) * 100.0),
        _ => None,
    };

    if temperature_c.is_some_and(|t| t >= temp_critical_c) || mem_pct.is_some_and(|m| m >= 95.0) {
        return HealthState::Critical;
    }

    if temperature_c.is_some_and(|t| t >= temp_warn_c)
        || mem_pct.is_some_and(|m| m >= 85.0)
        || cpu_usage_pct.is_some_and(|c| c >= 90.0)
    {
        return HealthState::Warning;
    }

    if memory_total_mb.is_some() || cpu_usage_pct.is_some() {
        HealthState::Healthy
    } else {
        HealthState::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_computes_delta() {
        let s1 = parse_proc_stat("cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\n")
            .unwrap();
        let s2 = parse_proc_stat("cpu  150 0 75 925 0 0 0 0 0 0\n").unwrap();
        // total delta = 150, idle delta = 75 -> 50.0%
        assert_eq!(CpuStatSample::delta_usage_pct(s1, s2), Some(50.0));
    }

    #[test]
    fn parses_meminfo_and_df_and_nvidia_smi() {
        let mem = parse_meminfo(
            "MemTotal: 32768000 kB\nMemFree: 4096000 kB\nMemAvailable: 20480000 kB\n",
        )
        .unwrap();
        assert_eq!(mem.total_mb, 32000);
        assert_eq!(mem.used_mb, 12000);

        let df = parse_df_kp(
            "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
             /dev/nvme0n1p2   524288000 104857600 419430400      20% /\n",
        )
        .unwrap();
        assert_eq!(df.total_gb, 500.0);
        assert_eq!(df.used_gb, 100.0);

        let gpus = parse_nvidia_smi_csv(
            "0, NVIDIA GeForce RTX 4090, 42, 8192, 24564, 58, 210.5\n\
             1, NVIDIA RTX A4000, [N/A], 1024, 16376, 44, 65.2\n",
        );
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].name, "NVIDIA GeForce RTX 4090");
        assert_eq!(gpus[0].utilization_pct, Some(42.0));
        assert_eq!(gpus[0].memory_used_mb, Some(8192));
        assert_eq!(gpus[1].utilization_pct, None);
    }
}
