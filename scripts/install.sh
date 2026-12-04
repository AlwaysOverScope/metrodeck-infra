#!/usr/bin/env bash
set -euo pipefail

# MetroDeck Infra (`ae-infra`) 1-line bootstrap installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/AlwaysOverScope/metrodeck-infra/main/scripts/install.sh | sudo bash -s -- \
#     --mode host-node --auth pairing-token --pairing-token "<secret>" --bind 0.0.0.0:8430

MODE="host-node"
AUTH="disabled"
PAIRING_TOKEN=""
OIDC_ISSUER=""
OIDC_CLIENT_ID=""
OIDC_ADMIN_SUBS=""
OIDC_ADMIN_EMAILS=""
OIDC_ALLOWED_SUBS=""
OIDC_ALLOWED_EMAILS=""
AUTO_UPDATE="false"
PUBLIC_URL=""
OPEN_PORT="false"
USE_TAILSCALE="false"
BIND="0.0.0.0:8430"
BINARY_SOURCE=""
RELEASE_URL_BASE="${AE_INFRA_RELEASE_URL_BASE:-https://github.com/AlwaysOverScope/metrodeck-infra/releases/latest/download}"
INSTALL_BIN="/usr/local/bin/metrodeck-infra"
CONFIG_DIR="/etc/auto-entity-infra"
CONFIG_PATH="${CONFIG_DIR}/config.toml"
STATE_DIR="/var/lib/auto-entity-infra"
SERVICE_PATH="/etc/systemd/system/ae-infra.service"

usage() {
  cat <<'EOF'
Install and register the standalone ae-infra daemon.

Options:
  --mode <host-node|control-plane|local-hosted>  Infra mode (default: host-node)
  --auth <disabled|pairing-token|oidc>           Auth mode (default: disabled)
  --pairing-token <token>                        Shared bearer token (sets auth=pairing-token if disabled)
  --bind <addr:port>                             Listen address (default: 0.0.0.0:8430)
  --binary <path>                                Install from a local prebuilt ae-infra binary
  -h, --help                                     Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="$2"
      shift 2
      ;;
    --auth)
      AUTH="$2"
      shift 2
      ;;
    --pairing-token)
      PAIRING_TOKEN="$2"
      shift 2
      ;;
    --oidc-issuer)
      OIDC_ISSUER="$2"
      shift 2
      ;;
    --oidc-client-id)
      OIDC_CLIENT_ID="$2"
      shift 2
      ;;
    --oidc-admin-sub)
      OIDC_ADMIN_SUBS="${OIDC_ADMIN_SUBS:+${OIDC_ADMIN_SUBS},}$2"
      shift 2
      ;;
    --oidc-admin-email)
      OIDC_ADMIN_EMAILS="${OIDC_ADMIN_EMAILS:+${OIDC_ADMIN_EMAILS},}$2"
      shift 2
      ;;
    --oidc-allowed-sub)
      OIDC_ALLOWED_SUBS="${OIDC_ALLOWED_SUBS:+${OIDC_ALLOWED_SUBS},}$2"
      shift 2
      ;;
    --oidc-allowed-email)
      OIDC_ALLOWED_EMAILS="${OIDC_ALLOWED_EMAILS:+${OIDC_ALLOWED_EMAILS},}$2"
      shift 2
      ;;
    --auto-update)
      AUTO_UPDATE="true"
      shift 1
      ;;
    --public-url)
      PUBLIC_URL="$2"
      shift 2
      ;;
    --tailscale)
      USE_TAILSCALE="true"
      shift 1
      ;;
    --open-port)
      OPEN_PORT="true"
      shift 1
      ;;
    --bind)
      BIND="$2"
      shift 2
      ;;
    --binary)
      BINARY_SOURCE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -n "${PAIRING_TOKEN}" && "${AUTH}" == "disabled" ]]; then
  AUTH="pairing-token"
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run install.sh as root (or via sudo)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) TARGET_ARCH="x86_64" ;;
  aarch64|arm64) TARGET_ARCH="aarch64" ;;
  *)
    echo "Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

mkdir -p "${CONFIG_DIR}" "${STATE_DIR}"

if [[ -n "${BINARY_SOURCE}" ]]; then
  echo "[metrodeck-infra] Installing local binary from ${BINARY_SOURCE} -> ${INSTALL_BIN}"
  install -m 0755 "${BINARY_SOURCE}" "${INSTALL_BIN}"
elif [[ -x "./target/release/metrodeck-infra" ]]; then
  echo "[metrodeck-infra] Installing locally built release binary -> ${INSTALL_BIN}"
  install -m 0755 "./target/release/metrodeck-infra" "${INSTALL_BIN}"
elif [[ -x "./target/debug/metrodeck-infra" ]]; then
  echo "[metrodeck-infra] Installing locally built debug binary -> ${INSTALL_BIN}"
  install -m 0755 "./target/debug/metrodeck-infra" "${INSTALL_BIN}"
else
  DOWNLOAD_URL="${RELEASE_URL_BASE}/metrodeck-infra-linux-${TARGET_ARCH}"
  TMP_BIN="$(mktemp)"
  echo "[metrodeck-infra] Downloading ${DOWNLOAD_URL}..."
  curl -fsSL "${DOWNLOAD_URL}" -o "${TMP_BIN}"
  install -m 0755 "${TMP_BIN}" "${INSTALL_BIN}"
  rm -f "${TMP_BIN}"
fi
ln -sf "${INSTALL_BIN}" /usr/local/bin/ae-infra

INIT_ARGS=(
  --init-config
  --config "${CONFIG_PATH}"
  --mode "${MODE}"
  --auth "${AUTH}"
  --bind "${BIND}"
)
if [[ -n "${PAIRING_TOKEN}" ]]; then
  INIT_ARGS+=(--pairing-token "${PAIRING_TOKEN}")
fi
if [[ -n "${OIDC_ISSUER}" ]]; then
  INIT_ARGS+=(--oidc-issuer "${OIDC_ISSUER}")
fi
if [[ -n "${OIDC_CLIENT_ID}" ]]; then
  INIT_ARGS+=(--oidc-client-id "${OIDC_CLIENT_ID}")
fi
if [[ -n "${OIDC_ADMIN_SUBS}" ]]; then
  INIT_ARGS+=(--oidc-admin-sub "${OIDC_ADMIN_SUBS}")
fi
if [[ -n "${OIDC_ADMIN_EMAILS}" ]]; then
  INIT_ARGS+=(--oidc-admin-email "${OIDC_ADMIN_EMAILS}")
fi
if [[ -n "${OIDC_ALLOWED_SUBS}" ]]; then
  INIT_ARGS+=(--oidc-allowed-sub "${OIDC_ALLOWED_SUBS}")
fi
if [[ -n "${OIDC_ALLOWED_EMAILS}" ]]; then
  INIT_ARGS+=(--oidc-allowed-email "${OIDC_ALLOWED_EMAILS}")
fi
if [[ "${AUTO_UPDATE}" == "true" ]]; then
  INIT_ARGS+=(--auto-update)
fi
if [[ -n "${PUBLIC_URL}" ]]; then
  INIT_ARGS+=(--public-url "${PUBLIC_URL}")
fi

if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo "[ae-infra] Writing initial configuration to ${CONFIG_PATH}"
  "${INSTALL_BIN}" "${INIT_ARGS[@]}"
  chmod 0640 "${CONFIG_PATH}"
else
  echo "[ae-infra] Existing configuration preserved at ${CONFIG_PATH}"
fi

if [[ -f "./systemd/ae-infra.service" ]]; then
  install -m 0644 "./systemd/ae-infra.service" "${SERVICE_PATH}"
else
  cat > "${SERVICE_PATH}" <<'UNIT'
[Unit]
Description=Auto-Entity Infra Host & Control-Plane Daemon (ae-infra)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/metrodeck-infra --config /etc/auto-entity-infra/config.toml
Restart=on-failure
RestartSec=3
Environment=RUST_LOG=info
EnvironmentFile=-/etc/auto-entity-infra/env
LimitNOFILE=65536
WorkingDirectory=/var/lib/auto-entity-infra
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now ae-infra.service
  echo "[ae-infra] systemd unit ae-infra.service enabled and started."
else
  echo "[ae-infra] systemd not detected; start manually with: ${INSTALL_BIN} --config ${CONFIG_PATH}"
fi

PORT_NUM="${BIND##*:}"
if [[ "${OPEN_PORT}" == "true" ]]; then
  if command -v ufw >/dev/null 2>&1; then
    echo "[ae-infra] Opening TCP port ${PORT_NUM} via ufw..."
    ufw allow "${PORT_NUM}/tcp" >/dev/null || true
  elif command -v firewall-cmd >/dev/null 2>&1; then
    echo "[ae-infra] Opening TCP port ${PORT_NUM} via firewall-cmd..."
    firewall-cmd --permanent --add-port="${PORT_NUM}/tcp" >/dev/null || true
    firewall-cmd --reload >/dev/null || true
  else
    echo "[ae-infra] Note: ensure TCP port ${PORT_NUM} is allowed in your firewall/router."
  fi
fi

if [[ "${USE_TAILSCALE}" == "true" ]]; then
  if command -v tailscale >/dev/null 2>&1; then
    TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
    echo "[ae-infra] Tailscale detected (zero open public ports needed): http://${TS_IP:-<tailnet-ip>}:${PORT_NUM}"
  else
    echo "[ae-infra] Tailscale not installed yet. Install with: curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up"
  fi
fi

echo "[ae-infra] Done! Verify health at: http://${BIND}/health"
