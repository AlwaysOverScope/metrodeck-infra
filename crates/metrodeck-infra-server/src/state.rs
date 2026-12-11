use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use metrodeck_infra_drivers::DriverRegistry;
use metrodeck_infra_protocol::{
    ComputeEnvironment, HostTelemetrySnapshot, InfraConfig, InfraEndpointCandidate, InfraEvent,
    InfraSession,
};
use metrodeck_infra_telemetry::TelemetryCollector;
use chrono::Utc;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock, broadcast, watch};
use uuid::Uuid;

use crate::auth::OidcVerifier;

pub const TELEMETRY_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct CachedTelemetry {
    pub collected_at: Instant,
    pub snapshot: HostTelemetrySnapshot,
}

#[derive(Clone)]
pub struct CachedEndpoints {
    pub fetched_at: Instant,
    pub bind: String,
    pub public_url: Option<String>,
    pub endpoints: Vec<InfraEndpointCandidate>,
}

#[derive(Clone)]
pub struct InfraAppState {
    pub config: Arc<RwLock<InfraConfig>>,
    pub config_path: Arc<PathBuf>,
    pub config_write_lock: Arc<Mutex<()>>,
    pub config_version_tx: watch::Sender<u64>,
    pub bound_addr: Option<SocketAddr>,
    pub drivers: Arc<RwLock<DriverRegistry>>,
    pub environments: Arc<RwLock<BTreeMap<String, ComputeEnvironment>>>,
    pub deleting_envs: Arc<StdMutex<HashSet<String>>>,
    pub sessions: Arc<RwLock<BTreeMap<String, InfraSession>>>,
    pub telemetry: Arc<TelemetryCollector>,
    pub latest_telemetry: Arc<RwLock<Option<CachedTelemetry>>>,
    pub telemetry_collect_lock: Arc<Mutex<()>>,
    pub endpoints_cache: Arc<RwLock<Option<CachedEndpoints>>>,
    pub endpoints_refresh_lock: Arc<Mutex<()>>,
    pub active_sse_streams: Arc<StdMutex<HashMap<String, usize>>>,
    pub update_lock: Arc<Mutex<()>>,
    pub events_tx: broadcast::Sender<InfraEvent>,
    pub oidc_verifier: Arc<OidcVerifier>,
}

impl InfraAppState {
    pub fn new(config: InfraConfig, config_path: PathBuf) -> Self {
        let drivers = DriverRegistry::from_config(&config.provisioner);
        let (events_tx, _) = broadcast::channel(256);
        let (config_version_tx, _) = watch::channel(0u64);
        Self {
            config: Arc::new(RwLock::new(config)),
            config_path: Arc::new(config_path),
            config_write_lock: Arc::new(Mutex::new(())),
            config_version_tx,
            bound_addr: None,
            drivers: Arc::new(RwLock::new(drivers)),
            environments: Arc::new(RwLock::new(BTreeMap::new())),
            deleting_envs: Arc::new(StdMutex::new(HashSet::new())),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            telemetry: Arc::new(TelemetryCollector::new()),
            latest_telemetry: Arc::new(RwLock::new(None)),
            telemetry_collect_lock: Arc::new(Mutex::new(())),
            endpoints_cache: Arc::new(RwLock::new(None)),
            endpoints_refresh_lock: Arc::new(Mutex::new(())),
            active_sse_streams: Arc::new(StdMutex::new(HashMap::new())),
            update_lock: Arc::new(Mutex::new(())),
            events_tx,
            oidc_verifier: Arc::new(OidcVerifier::new()),
        }
    }

    pub fn with_bound_addr(mut self, addr: SocketAddr) -> Self {
        self.bound_addr = Some(addr);
        self
    }

    pub fn bump_config_version(&self) {
        self.config_version_tx.send_modify(|v| {
            *v = v.saturating_add(1);
        });
    }

    pub fn emit_event(&self, event_type: &str, tenant_id: Option<String>, payload: Value) {
        let event = InfraEvent {
            id: Uuid::now_v7().to_string(),
            event_type: event_type.to_string(),
            tenant_id,
            payload,
            timestamp: Utc::now(),
        };
        let _ = self.events_tx.send(event);
    }

    /// Return cached telemetry if fresh (< `TELEMETRY_CACHE_TTL`), otherwise collect once
    /// under a singleflight lock so concurrent requests cannot stampede subprocess probes.
    pub async fn get_or_collect_telemetry(&self) -> HostTelemetrySnapshot {
        {
            let guard = self.latest_telemetry.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.collected_at.elapsed() < TELEMETRY_CACHE_TTL {
                    return cached.snapshot.clone();
                }
            }
        }

        let _singleflight = self.telemetry_collect_lock.lock().await;
        {
            let guard = self.latest_telemetry.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.collected_at.elapsed() < TELEMETRY_CACHE_TTL {
                    return cached.snapshot.clone();
                }
            }
        }

        self.collect_and_cache_telemetry_unlocked().await
    }

    pub async fn collect_and_cache_telemetry(&self) -> HostTelemetrySnapshot {
        let _singleflight = self.telemetry_collect_lock.lock().await;
        self.collect_and_cache_telemetry_unlocked().await
    }

    async fn collect_and_cache_telemetry_unlocked(&self) -> HostTelemetrySnapshot {
        let cfg = self.config.read().await.clone();
        let snap = self
            .telemetry
            .collect(&cfg.infra_id, &cfg.monitoring, &cfg.power_policy)
            .await;
        *self.latest_telemetry.write().await = Some(CachedTelemetry {
            collected_at: Instant::now(),
            snapshot: snap.clone(),
        });
        snap
    }
}
