use std::collections::BTreeMap;
use std::time::Duration;

use metrodeck_infra_protocol::{HealthState, UpsTelemetry};
use anyhow::{Context, Result, bail};
use tokio::process::Command;

const UPSC_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Parse raw stdout from NUT `upsc <ups_name>` into `UpsTelemetry`.
pub fn parse_upsc_output(raw: &str) -> UpsTelemetry {
    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let key = key.trim();
            let value = value.trim();
            if !key.is_empty() && !value.is_empty() {
                kv.insert(key, value);
            }
        }
    }

    let status = kv.get("ups.status").copied().unwrap_or("").to_string();
    let battery_charge_pct = kv
        .get("battery.charge")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let battery_runtime_sec = kv
        .get("battery.runtime")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.round() as u64);
    let load_pct = kv
        .get("ups.load")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let input_voltage = kv
        .get("input.voltage")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite());

    let output_watts = kv
        .get("ups.realpower")
        .or_else(|| kv.get("ups.power"))
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .or_else(|| {
            let nominal = kv
                .get("ups.realpower.nominal")
                .or_else(|| kv.get("ups.power.nominal"))
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| v.is_finite())?;
            let load = load_pct?;
            Some(((nominal * (load / 100.0)) * 10.0).round() / 10.0)
        });

    let mut telemetry = UpsTelemetry {
        status,
        battery_charge_pct,
        battery_runtime_sec,
        load_pct,
        input_voltage,
        output_watts,
        health: HealthState::Unknown,
    };
    telemetry.health = derive_ups_health(&telemetry);
    telemetry
}

/// Derive an operational `HealthState` from NUT `UpsTelemetry`.
pub fn derive_ups_health(ups: &UpsTelemetry) -> HealthState {
    let tokens: Vec<&str> = ups.status.split_whitespace().collect();
    if tokens.is_empty() {
        return HealthState::Unknown;
    }

    let has = |flag: &str| tokens.iter().any(|t| t.eq_ignore_ascii_case(flag));

    if has("LB")
        || has("FSD")
        || has("OVER")
        || has("RB")
        || has("OFF")
        || ups.battery_charge_pct.is_some_and(|c| c < 20.0)
    {
        return HealthState::Critical;
    }

    if has("OB")
        || has("DISCHRG")
        || has("BYPASS")
        || has("TRIM")
        || has("BOOST")
        || ups.battery_charge_pct.is_some_and(|c| c < 50.0)
        || ups.load_pct.is_some_and(|l| l >= 85.0)
    {
        return HealthState::Warning;
    }

    if has("OL") {
        HealthState::Healthy
    } else {
        HealthState::Unknown
    }
}

/// Validate `upsc_bin` against an explicit allowlist of safe NUT binary names/paths.
pub fn validate_upsc_bin(upsc_bin: &str) -> Result<()> {
    match upsc_bin.trim() {
        "upsc" | "/usr/bin/upsc" | "/bin/upsc" => Ok(()),
        other => bail!(
            "disallowed upsc_bin '{other}' (allowed: 'upsc', '/usr/bin/upsc', '/bin/upsc')"
        ),
    }
}

/// Validate `ups_name` is non-empty, not a CLI flag, and uses safe NUT target characters.
pub fn validate_ups_name(ups_name: &str) -> Result<()> {
    let trimmed = ups_name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        bail!("ups_name must be 1..=128 characters");
    }
    if trimmed.starts_with('-') {
        bail!("ups_name must not start with '-'");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        bail!("ups_name contains disallowed characters");
    }
    Ok(())
}

/// Execute `upsc <ups_name>` and parse its output.
pub async fn collect_ups_telemetry(upsc_bin: &str, ups_name: &str) -> Result<UpsTelemetry> {
    validate_upsc_bin(upsc_bin)?;
    validate_ups_name(ups_name)?;
    let bin = upsc_bin.trim();
    let name = ups_name.trim();

    let mut cmd = Command::new(bin);
    cmd.arg(name).kill_on_drop(true);

    let output = tokio::time::timeout(UPSC_PROBE_TIMEOUT, cmd.output())
        .await
        .map_err(|_| anyhow::anyhow!("'{bin} {name}' timed out after {:?}", UPSC_PROBE_TIMEOUT))?
        .with_context(|| format!("spawn '{bin} {name}'"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "'{bin} {name}' failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_upsc_output(&stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cyberpower_nut_output_and_derives_watts() {
        let sample = "\
battery.charge: 100
battery.runtime: 2415
input.voltage: 121.4
ups.load: 24
ups.realpower.nominal: 900
ups.status: OL
";
        let ups = parse_upsc_output(sample);
        assert_eq!(ups.status, "OL");
        assert_eq!(ups.battery_charge_pct, Some(100.0));
        assert_eq!(ups.battery_runtime_sec, Some(2415));
        assert_eq!(ups.output_watts, Some(216.0));
        assert_eq!(ups.health, HealthState::Healthy);
    }

    #[test]
    fn detects_ob_lb_critical_status() {
        let sample = "\
ups.status: OB LB
battery.charge: 12
battery.runtime: 120
ups.load: 40
ups.realpower: 310.0
";
        let ups = parse_upsc_output(sample);
        assert_eq!(ups.health, HealthState::Critical);
        assert_eq!(ups.output_watts, Some(310.0));
    }

    #[test]
    fn validates_upsc_bin_and_ups_name() {
        assert!(validate_upsc_bin("upsc").is_ok());
        assert!(validate_upsc_bin("/usr/bin/upsc").is_ok());
        assert!(validate_upsc_bin("/bin/upsc").is_ok());
        assert!(validate_upsc_bin("/bin/sh").is_err());
        assert!(validate_upsc_bin("upsc; id").is_err());

        assert!(validate_ups_name("ups@localhost").is_ok());
        assert!(validate_ups_name("cyberpower@127.0.0.1:3493").is_ok());
        assert!(validate_ups_name("-L").is_err());
        assert!(validate_ups_name("ups; rm -rf /").is_err());
        assert!(validate_ups_name("").is_err());
    }
}
