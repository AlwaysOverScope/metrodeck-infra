#!/usr/bin/env bash
set -euo pipefail

# MetroDeck Infra (`ae-infra`) 1-line bootstrap installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/AlwaysOverScope/metrodeck-infra/main/scripts/install.sh | sudo bash -s -- \
#     --mode host-node --auth pairing-token --bind 127.0.0.1:8430

MODE="host-node"
AUTH="disabled"
PAIRING_TOKEN="${AE_INFRA_PAIRING_TOKEN:-}"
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
BIND="127.0.0.1:8430"
BINARY_SOURCE=""
RELEASE_URL_BASE="${AE_INFRA_RELEASE_URL_BASE:-https://github.com/AlwaysOverScope/metrodeck-infra/releases/latest/download}"
INSTALL_BIN="/usr/local/bin/metrodeck-infra"
CONFIG_DIR="/etc/auto-entity-infra"
STATE_DIR="/var/lib/auto-entity-infra"
CONFIG_PATH="${STATE_DIR}/config.toml"
SERVICE_PATH="/etc/systemd/system/ae-infra.service"
SERVICE_USER="ae-infra"

usage() {
  cat <<'EOF'
Install and register the standalone ae-infra daemon.

Options:
  --mode <host-node|control-plane|local-hosted>  Infra mode (default: host-node)
  --auth <disabled|pairing-token|oidc>           Auth mode (default: disabled on loopback; auto pairing-token on non-loopback)
  --pairing-token <token>                        Shared bearer token (prefer AE_INFRA_PAIRING_TOKEN env var)
  --bind <addr:port>                             Listen address (default: 127.0.0.1:8430)
  --binary <path>                                Install from an explicit local prebuilt ae-infra binary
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

PORT_NUM="${BIND##*:}"
if [[ ! "${PORT_NUM}" =~ ^[0-9]+$ ]] || (( PORT_NUM < 1 || PORT_NUM > 65535 )); then
  echo "[metrodeck-infra] Invalid port in --bind '${BIND}': must be an integer in 1..=65535." >&2
  exit 1
fi

is_loopback_bind() {
  case "$1" in
    127.*:*|\[::1\]:*|localhost:*) return 0 ;;
    *) return 1 ;;
  esac
}

generate_pairing_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

if [[ -n "${PAIRING_TOKEN}" && "${AUTH}" == "disabled" ]]; then
  AUTH="pairing-token"
fi

GENERATED_TOKEN="false"
if [[ "${AUTH}" == "disabled" ]] && ! is_loopback_bind "${BIND}"; then
  echo "[metrodeck-infra] Non-loopback bind (${BIND}) requires authentication; auto-generating pairing token."
  PAIRING_TOKEN="$(generate_pairing_token)"
  AUTH="pairing-token"
  GENERATED_TOKEN="true"
fi

if [[ "${AUTH}" == "pairing-token" && -z "${PAIRING_TOKEN}" ]]; then
  PAIRING_TOKEN="$(generate_pairing_token)"
  GENERATED_TOKEN="true"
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

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

if [[ -L "${CONFIG_DIR}" || -L "${STATE_DIR}" || -L "${CONFIG_PATH}" ]]; then
  echo "[metrodeck-infra] Refusing install: configuration or state path must not be a symlink." >&2
  exit 1
fi

mkdir -p "${CONFIG_DIR}" "${STATE_DIR}"
chown root:"${SERVICE_USER}" "${CONFIG_DIR}"
chmod 0750 "${CONFIG_DIR}"
chown "${SERVICE_USER}:${SERVICE_USER}" "${STATE_DIR}"
chmod 0750 "${STATE_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [[ -n "${BINARY_SOURCE}" ]]; then
  if [[ ! -f "${BINARY_SOURCE}" ]]; then
    echo "Specified --binary does not exist: ${BINARY_SOURCE}" >&2
    exit 1
  fi
  echo "[metrodeck-infra] Installing local binary from ${BINARY_SOURCE} -> ${INSTALL_BIN}"
  install -m 0755 "${BINARY_SOURCE}" "${INSTALL_BIN}"
else
  if [[ "${RELEASE_URL_BASE}" != https://* ]]; then
    echo "[metrodeck-infra] Refusing install: RELEASE_URL_BASE must use https://" >&2
    exit 1
  fi
  ASSET_NAME="metrodeck-infra-linux-${TARGET_ARCH}"
  DOWNLOAD_URL="${RELEASE_URL_BASE}/${ASSET_NAME}"
  TMP_BIN="${TMP_DIR}/${ASSET_NAME}"
  TMP_SUMS="${TMP_DIR}/SHA256SUMS.txt"

  echo "[metrodeck-infra] Downloading ${DOWNLOAD_URL}..."
  curl --proto '=https' --tlsv1.2 -fsSL "${DOWNLOAD_URL}" -o "${TMP_BIN}"

  EXPECTED_SHA=""
  if curl --proto '=https' --tlsv1.2 -fsSL "${RELEASE_URL_BASE}/SHA256SUMS.txt" -o "${TMP_SUMS}" 2>/dev/null; then
    EXPECTED_SHA="$(awk -v name="${ASSET_NAME}" '$2 == name || $2 == ("*" name) { print $1; exit }' "${TMP_SUMS}" || true)"
  elif curl --proto '=https' --tlsv1.2 -fsSL "${DOWNLOAD_URL}.sha256" -o "${TMP_SUMS}" 2>/dev/null; then
    EXPECTED_SHA="$(awk '{ print $1; exit }' "${TMP_SUMS}" || true)"
  fi

  if [[ ! "${EXPECTED_SHA}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[metrodeck-infra] Refusing install: missing or invalid SHA-256 checksum for ${ASSET_NAME}." >&2
    exit 1
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMP_BIN}" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMP_BIN}" | awk '{ print $1 }')"
  else
    echo "[metrodeck-infra] Refusing install: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi

  if [[ "${ACTUAL_SHA,,}" != "${EXPECTED_SHA,,}" ]]; then
    echo "[metrodeck-infra] Refusing install: SHA-256 mismatch (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
    exit 1
  fi

  echo "[metrodeck-infra] Verified SHA-256 (${ACTUAL_SHA}) for ${ASSET_NAME}"
  install -m 0755 "${TMP_BIN}" "${INSTALL_BIN}"
fi
ln -sf "${INSTALL_BIN}" /usr/local/bin/ae-infra

INIT_ARGS=(
  --init-config
  --config "${CONFIG_PATH}"
  --mode "${MODE}"
  --auth "${AUTH}"
  --bind "${BIND}"
)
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

if [[ -L "${CONFIG_PATH}" ]]; then
  echo "[metrodeck-infra] Refusing install: ${CONFIG_PATH} must not be a symlink." >&2
  exit 1
fi

if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo "[ae-infra] Writing initial configuration to ${CONFIG_PATH}"
  if [[ -n "${PAIRING_TOKEN}" ]]; then
    AE_INFRA_PAIRING_TOKEN="${PAIRING_TOKEN}" "${INSTALL_BIN}" "${INIT_ARGS[@]}"
  else
    "${INSTALL_BIN}" "${INIT_ARGS[@]}"
  fi
  if [[ -L "${CONFIG_PATH}" ]]; then
    echo "[metrodeck-infra] Refusing install: ${CONFIG_PATH} became a symlink." >&2
    exit 1
  fi
  chmod 0600 "${CONFIG_PATH}"
  if [[ "${GENERATED_TOKEN}" == "true" ]]; then
    echo "[ae-infra] Generated pairing token (saved in ${CONFIG_PATH}): ${PAIRING_TOKEN}"
  fi
else
  echo "[ae-infra] Existing configuration preserved at ${CONFIG_PATH}"
  chmod 0600 "${CONFIG_PATH}"
fi
chown root:"${SERVICE_USER}" "${CONFIG_DIR}"
chmod 0750 "${CONFIG_DIR}"
chown "${SERVICE_USER}:${SERVICE_USER}" "${STATE_DIR}" "${CONFIG_PATH}"

cat > "${SERVICE_PATH}" <<'UNIT'
[Unit]
Description=Auto-Entity Infra Host & Control-Plane Daemon (ae-infra)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ae-infra
Group=ae-infra
ExecStart=/usr/local/bin/metrodeck-infra --config /var/lib/auto-entity-infra/config.toml
Restart=on-failure
RestartSec=3
Environment=RUST_LOG=info
EnvironmentFile=-/etc/auto-entity-infra/env
LimitNOFILE=65536
WorkingDirectory=/var/lib/auto-entity-infra
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/auto-entity-infra
PrivateTmp=true
CapabilityBoundingSet=
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "${SERVICE_PATH}"

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now ae-infra.service
  echo "[ae-infra] systemd unit ae-infra.service enabled and started."
else
  echo "[ae-infra] systemd not detected; start manually with: ${INSTALL_BIN} --config ${CONFIG_PATH}"
fi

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
