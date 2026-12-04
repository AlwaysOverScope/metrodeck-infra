# MetroDeck Infra (`metrodeck-infra` / `metrodeck-infra`)

Standalone host-node & multi-tenant control-plane daemon for the [**MetroDeck**](https://github.com/AlwaysOverScope/metrodeck) stack.

Each Linux/macOS/WSL host, homelab server, or hypervisor/cloud controller runs a single static Rust binary (`metrodeck-infra`) exposing the unified `/infra/v1/*` HTTP + SSE protocol.

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| [`crates/metrodeck-infra-protocol`](crates/metrodeck-infra-protocol) | Shared wire protocol, `InfraConfig`, telemetry snapshots, compute environments, power actions, and `TenantContext` types |
| [`crates/metrodeck-infra-telemetry`](crates/metrodeck-infra-telemetry) | Linux `/proc` & `/sys` host metrics, `statvfs` disk metrics, optional `nvidia-smi` GPU & NUT `upsc` UPS collectors, and automated low-battery drain policy evaluator |
| [`crates/metrodeck-infra-drivers`](crates/metrodeck-infra-drivers) | Uniform `ComputeDriver` trait with `LocalDriver`, `DockerDriver`, `ProxmoxDriver`, `DigitalOceanDriver`, `CloudVmDriver`, and `SshPoolDriver` |
| [`crates/metrodeck-infra-server`](crates/metrodeck-infra-server) | Axum `/infra/v1/*` daemon (`metrodeck-infra`) with `disabled`, `pairing_token`, and multi-tenant `oidc` (JWKS RS256 + HS256) auth middleware and atomic `config.toml` persistence |

## Quickstart

### Build & Run Locally

```bash
cargo build --bin metrodeck-infra

# Initialize a starter config
./target/debug/metrodeck-infra --init-config --config ./ae-infra.toml --mode host-node --auth disabled --bind 0.0.0.0:8430

# Start the daemon
./target/debug/metrodeck-infra --config ./ae-infra.toml
```

### Pairing-Token Mode

```bash
./target/debug/metrodeck-infra --mode host-node --auth pairing-token --pairing-token "my-secret-token" --bind 0.0.0.0:8430
```

### Multi-Tenant OIDC Control-Plane Mode

Configure `[auth]` and `[auth.oidc]` in `config.toml`:

```toml
kind = "control_plane"
bind = "0.0.0.0:8430"

[auth]
mode = "oidc"

[auth.oidc]
issuer_url = "https://auth.example.com/application/o/ae-infra"
client_id = "ae-infra"
audience = "ae-infra-api"
admin_groups = ["infra-admins"]
```

In `oidc` mode:
- The verified JWT `sub` claim maps directly to `tenant_id`.
- Provisioned Docker networks and Proxmox resource pools are isolated per tenant (`ae-tenant-<id>`).
- Non-admin tenants can only list, inspect, and delete their own environments and sessions.
- Host-level configuration (`GET/PUT /infra/v1/config`), power actions (`POST /infra/v1/power/{action}`), and self-update (`POST /infra/v1/update`) require membership in `admin_groups`.

### Systemd Bootstrap Installer

```bash
sudo ./scripts/install.sh \
  --mode host-node \
  --auth pairing-token \
  --pairing-token "<secret>" \
  --bind 0.0.0.0:8430
```

## `/infra/v1/*` API Contract

| Endpoint | Auth Scope | Description |
| :--- | :--- | :--- |
| `GET /health` & `GET /infra/v1/health` | Public | Liveness & version check |
| `GET /infra/v1/info` | Public | Capabilities, `InfraKind`, `InfraAuthMode`, OIDC discovery hints, enabled drivers |
| `GET /infra/v1/telemetry` | Tenant / Admin | Live CPU, RAM, disk, load avg, thermal, GPU, and NUT UPS snapshot |
| `GET /infra/v1/events` | Tenant / Admin | Server-Sent Events stream (tenant-filtered in `oidc` mode) |
| `GET /infra/v1/config` & `PUT /infra/v1/config` | Infra Admin | Read or atomically persist `config.toml` and reload driver registry |
| `POST /infra/v1/power/{action}` | Infra Admin | `drain`, `reboot`, `shutdown`, `wol`, or `ups_test` (supports `dry_run: true`) |
| `GET /infra/v1/environments` | Tenant-Scoped | List compute environments visible to the caller |
| `POST /infra/v1/environments` | Tenant-Scoped | Provision a compute environment (`shared_host`, `vm_per_tenant`, or `vm_per_session`) |
| `DELETE /infra/v1/environments/{env_id}` | Tenant-Scoped | Destroy a compute environment owned by the caller (or any environment as admin) |
| `GET/POST /infra/v1/sessions` & `DELETE /infra/v1/sessions/{id}` | Tenant-Scoped | Manage tenant-scoped agent sessions |
| `POST /infra/v1/update` | Infra Admin | Report version and staged atomic binary self-update readiness |

## Testing

```bash
cargo test
```
