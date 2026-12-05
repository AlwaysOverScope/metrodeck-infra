use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use metrodeck_infra_drivers::DriverRegistry;
use metrodeck_infra_protocol::{
    ComputeEnvironment, HostTelemetrySnapshot, InfraConfig, InfraEndpointCandidate, InfraEvent,
    InfraSession,
};
use metrodeck_infra_telemetry::TelemetryCollector;
use chrono::Utc;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock, broadcast};
use uuid::Uuid;

use crate::auth::OidcVerifier;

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
    pub bound_addr: Option<SocketAddr>,
    pub drivers: Arc<RwLock<DriverRegistry>>,
    pub environments: Arc<RwLock<BTreeMap<String, ComputeEnvironment>>>,
    pub sessions: Arc<RwLock<BTreeMap<String, InfraSession>>>,
    pub telemetry: Arc<TelemetryCollector>,
    pub latest_telemetry: Arc<RwLock<Option<HostTelemetrySnapshot>>>,
    pub endpoints_cache: Arc<RwLock<Option<CachedEndpoints>>>,
    pub update_lock: Arc<Mutex<()>>,
    pub events_tx: broadcast::Sender<InfraEvent>,
    pub oidc_verifier: Arc<OidcVerifier>,
}

impl InfraAppState {
    pub fn new(config: InfraConfig, config_path: PathBuf) -> Self {
        let drivers = DriverRegistry::from_config(&config.provisioner);
        let (events_tx, _) = broadcast::channel(256);
        Self {
            config: Arc::new(RwLock::new(config)),
            config_path: Arc::new(config_path),
            bound_addr: None,
            drivers: Arc::new(RwLock::new(drivers)),
            environments: Arc::new(RwLock::new(BTreeMap::new())),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            telemetry: Arc::new(TelemetryCollector::new()),
            latest_telemetry: Arc::new(RwLock::new(None)),
            endpoints_cache: Arc::new(RwLock::new(None)),
            update_lock: Arc::new(Mutex::new(())),
            events_tx,
            oidc_verifier: Arc::new(OidcVerifier::new()),
        }
    }

    pub fn with_bound_addr(mut self, addr: SocketAddr) -> Self {
        self.bound_addr = Some(addr);
        self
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

    pub async fn collect_and_cache_telemetry(&self) -> HostTelemetrySnapshot {
        let cfg = self.config.read().await.clone();
        let snap = self
            .telemetry
            .collect(&cfg.infra_id, &cfg.monitoring, &cfg.power_policy)
            .await;
        *self.latest_telemetry.write().await = Some(snap.clone());
        snap
    }
}
