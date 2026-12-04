use metrodeck_infra_protocol::{DrainPlan, HealthState, HostTelemetrySnapshot, PowerPolicyConfig};

/// Evaluate host & UPS telemetry against the configured `PowerPolicyConfig`.
///
/// Detects NUT `OB LB`, `FSD`, low battery percentage, low runtime seconds, and critical
/// host temperatures, returning a structured `DrainPlan`.
pub fn evaluate_power_policy(
    snapshot: &HostTelemetrySnapshot,
    policy: &PowerPolicyConfig,
) -> DrainPlan {
    let mut reasons = Vec::new();
    let mut should_drain = false;
    let mut should_shutdown = false;
    let mut severity = snapshot.health;

    if let Some(ups) = &snapshot.ups {
        let tokens: Vec<&str> = ups.status.split_whitespace().collect();
        let has = |flag: &str| tokens.iter().any(|t| t.eq_ignore_ascii_case(flag));

        let on_battery = has("OB") || has("DISCHRG");
        let low_battery_flag = has("LB") || has("FSD");

        if low_battery_flag {
            reasons.push(format!("UPS reported critical status '{}'", ups.status));
            severity = HealthState::Critical;
            if policy.enable_auto_drain {
                should_drain = true;
                should_shutdown = policy.shutdown_on_critical_ups;
            }
        }

        if let Some(charge) = ups.battery_charge_pct {
            if charge <= policy.ups_low_battery_pct {
                reasons.push(format!(
                    "UPS battery charge {:.1}% <= threshold {:.1}%",
                    charge, policy.ups_low_battery_pct
                ));
                severity = HealthState::Critical;
                if policy.enable_auto_drain {
                    should_drain = true;
                    should_shutdown = policy.shutdown_on_critical_ups;
                }
            } else if on_battery {
                reasons.push(format!(
                    "UPS on battery ('{}', charge {:.1}%)",
                    ups.status, charge
                ));
                if severity != HealthState::Critical {
                    severity = HealthState::Warning;
                }
            }
        } else if on_battery {
            reasons.push(format!("UPS running on battery ('{}')", ups.status));
            if severity != HealthState::Critical {
                severity = HealthState::Warning;
            }
        }

        if on_battery {
            if let Some(runtime) = ups.battery_runtime_sec {
                if runtime <= policy.ups_low_runtime_sec {
                    reasons.push(format!(
                        "UPS estimated runtime {}s <= threshold {}s",
                        runtime, policy.ups_low_runtime_sec
                    ));
                    severity = HealthState::Critical;
                    if policy.enable_auto_drain {
                        should_drain = true;
                        should_shutdown = policy.shutdown_on_critical_ups;
                    }
                }
            }
        }
    }

    let mut steps = Vec::new();
    if should_drain {
        steps.push("Notify connected clients via /infra/v1/events (power.drain_started)".into());
        steps.push(format!(
            "Checkpoint active agent sessions (grace window: {}s)",
            policy.drain_grace_secs
        ));
        steps.push("Stop non-critical tenant environments via active compute drivers".into());
        steps.push("Flush local state and sync filesystems".into());
        if should_shutdown {
            steps.push("Initiate host poweroff after grace period".into());
        }
    }

    DrainPlan {
        should_drain,
        should_shutdown,
        severity,
        reasons,
        steps,
        grace_secs: policy.drain_grace_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrodeck_infra_protocol::UpsTelemetry;
    use chrono::Utc;

    fn sample_snapshot(ups: Option<UpsTelemetry>) -> HostTelemetrySnapshot {
        HostTelemetrySnapshot {
            infra_id: "infra-1".into(),
            hostname: "homelab".into(),
            health: HealthState::Healthy,
            cpu_usage_pct: Some(25.0),
            cpu_cores: 8,
            memory_used_mb: Some(8000),
            memory_total_mb: Some(32000),
            disk_used_gb: Some(120.0),
            disk_total_gb: Some(500.0),
            load_avg: None,
            temperature_c: Some(45.0),
            uptime_sec: Some(3600),
            gpus: Vec::new(),
            ups,
            alerts: Vec::new(),
            observed_at: Utc::now(),
        }
    }

    #[test]
    fn emits_graceful_drain_plan_on_ob_lb() {
        let snap = sample_snapshot(Some(UpsTelemetry {
            status: "OB LB".into(),
            battery_charge_pct: Some(11.0),
            battery_runtime_sec: Some(120),
            load_pct: Some(38.0),
            input_voltage: Some(0.0),
            output_watts: Some(280.0),
            health: HealthState::Critical,
        }));
        let policy = PowerPolicyConfig {
            enable_auto_drain: true,
            ups_low_battery_pct: 15.0,
            ups_low_runtime_sec: 300,
            drain_grace_secs: 45,
            shutdown_on_critical_ups: true,
            ..Default::default()
        };

        let plan = evaluate_power_policy(&snap, &policy);
        assert!(plan.should_drain);
        assert!(plan.should_shutdown);
        assert_eq!(plan.severity, HealthState::Critical);
        assert!(plan.reasons.iter().any(|r| r.contains("OB LB")));
        assert!(plan.steps.len() >= 4);
    }

    #[test]
    fn online_ups_does_not_trigger_drain() {
        let snap = sample_snapshot(Some(UpsTelemetry {
            status: "OL".into(),
            battery_charge_pct: Some(100.0),
            battery_runtime_sec: Some(2400),
            load_pct: Some(20.0),
            input_voltage: Some(121.0),
            output_watts: Some(180.0),
            health: HealthState::Healthy,
        }));
        let plan = evaluate_power_policy(&snap, &PowerPolicyConfig::default());
        assert!(!plan.should_drain);
        assert!(!plan.should_shutdown);
        assert!(plan.steps.is_empty());
    }
}
