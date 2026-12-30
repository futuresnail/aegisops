#!/usr/bin/env bash
set -euo pipefail

SERVER_URL=""
REGISTER_TOKEN=""
LEGACY_TOKEN=""
EMERGENCY_IPS=""
INSTALL_DIR="/opt/ops-monitor"
CRED_FILE="/etc/ops-monitor/node.cred"
CA_CERT_SRC=""
CERT_PIN_SHA256=""
ARCH_OVERRIDE=""
DOWNLOAD_ONLY=0
REQUIRE_SHA256=1
ENABLE_FIREWALL=0

usage() {
  cat <<'EOF'
Usage:
  sudo bash install-agent.sh --server https://ops.example.com --register-token <ONE_TIME_TOKEN> [options]

Optional flags:
  --token <TOKEN>             Backward-compatible alias (reg_* uses one-time registration)
  --ca-cert <PATH>            Trusted CA PEM file (distributed out-of-band) for self-signed center TLS
  --cert-pin-sha256 <HEX>     Expected center leaf certificate SHA-256 fingerprint (64 hex chars)
  --enable-firewall           Explicitly enable host iptables OPS_GUARD (default: monitor-only)
  --emergency-ips <CSV>       Comma-separated emergency IPs never blocked when firewall is enabled
  --install-dir <DIR>         Target binary directory (default: /opt/ops-monitor)
  --cred-file <PATH>          Restricted 0600 credential file path (default: /etc/ops-monitor/node.cred)
  --arch <amd64|arm64>        Override detected CPU architecture
  --download-only             Download and verify binary + SHA-256 only (skip registration & systemd)
  --require-sha256            Enforce mandatory .sha256 verification (default: enabled)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_URL="${2:-}"; shift 2 ;;
    --register-token) REGISTER_TOKEN="${2:-}"; shift 2 ;;
    --token)
      VAL="${2:-}"
      if [[ "$VAL" == reg_* ]]; then
        REGISTER_TOKEN="$VAL"
      else
        LEGACY_TOKEN="$VAL"
      fi
      shift 2
      ;;
    --ca-cert) CA_CERT_SRC="${2:-}"; shift 2 ;;
    --cert-pin-sha256) CERT_PIN_SHA256="${2:-}"; shift 2 ;;
    --enable-firewall) ENABLE_FIREWALL=1; shift ;;
    --emergency-ips) EMERGENCY_IPS="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --cred-file) CRED_FILE="${2:-}"; shift 2 ;;
    --arch) ARCH_OVERRIDE="${2:-}"; shift 2 ;;
    --download-only) DOWNLOAD_ONLY=1; shift ;;
    --require-sha256) REQUIRE_SHA256=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$SERVER_URL" ]]; then
  usage >&2
  exit 1
fi

if [[ "$DOWNLOAD_ONLY" -ne 1 && -z "$REGISTER_TOKEN" && -z "$LEGACY_TOKEN" ]]; then
  echo "Error: --register-token <ONE_TIME_TOKEN> is required." >&2
  usage >&2
  exit 1
fi

SERVER_URL="${SERVER_URL%/}"
case "$SERVER_URL" in
  https://*) ;;
  http://127.0.0.1*|http://localhost*) ;;
  http://*)
    echo "Error: refusing to transmit node registration credentials over public plaintext HTTP (${SERVER_URL}). Use https://." >&2
    exit 1
    ;;
  *) echo "Error: --server must start with https:// (got: $SERVER_URL)" >&2; exit 1 ;;
esac

if [[ -n "$CA_CERT_SRC" && ! -s "$CA_CERT_SRC" ]]; then
  echo "Error: --ca-cert file not found or empty: ${CA_CERT_SRC}" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required to download ops-agent." >&2
  exit 1
fi

if [[ -n "$ARCH_OVERRIDE" ]]; then
  GOARCH="$ARCH_OVERRIDE"
else
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
  esac
fi

case "$GOARCH" in
  amd64|arm64) ;;
  *) echo "Unsupported target arch: $GOARCH (expected amd64 or arm64)" >&2; exit 1 ;;
esac

calc_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo ""
  fi
}

BIN_NAME="ops-agent-linux-${GOARCH}"
DOWNLOAD_URL="${SERVER_URL}/downloads/${BIN_NAME}"
SHA256_URL="${DOWNLOAD_URL}.sha256"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

TMP_BIN="${TMP_DIR}/${BIN_NAME}"
TMP_SHA="${TMP_DIR}/${BIN_NAME}.sha256"

CURL_OPTS=(-fsSL --connect-timeout 15 --max-time 300)
if [[ -n "$CA_CERT_SRC" ]]; then
  CURL_OPTS+=(--cacert "$CA_CERT_SRC")
fi

echo "[1/4] Downloading ${BIN_NAME} from ${DOWNLOAD_URL}..."
if ! curl "${CURL_OPTS[@]}" "$DOWNLOAD_URL" -o "$TMP_BIN"; then
  echo "Error: failed to download ${DOWNLOAD_URL}. Aborting installation." >&2
  echo "Hint: if using a self-signed center certificate, pass --ca-cert <CA_PEM> distributed via a trusted channel." >&2
  exit 1
fi

if [[ ! -s "$TMP_BIN" ]]; then
  echo "Error: downloaded file is empty (${DOWNLOAD_URL}). Aborting installation." >&2
  exit 1
fi

# 校验 ELF 魔数（7f 45 4c 46），防止网关或前端 SPA 回退返回 HTML 页面
MAGIC_HEX="$(od -An -tx1 -N4 "$TMP_BIN" | tr -d ' \t\r\n')"
if [[ "$MAGIC_HEX" != "7f454c46" ]]; then
  echo "Error: downloaded artifact is not a valid Linux ELF binary (magic=${MAGIC_HEX:-empty})." >&2
  echo "Hint: verify that ${DOWNLOAD_URL} serves the compiled binary instead of frontend HTML." >&2
  exit 1
fi

# 强制校验 SHA-256（缺失或不匹配均立即拒绝安装）
SHA_CURL_OPTS=(-fsSL --connect-timeout 10 --max-time 30)
if [[ -n "$CA_CERT_SRC" ]]; then
  SHA_CURL_OPTS+=(--cacert "$CA_CERT_SRC")
fi
if ! curl "${SHA_CURL_OPTS[@]}" "$SHA256_URL" -o "$TMP_SHA"; then
  echo "Error: required SHA-256 checksum file missing or unreachable at ${SHA256_URL}. Aborting installation." >&2
  exit 1
fi
EXPECTED_SHA="$(awk 'NR==1 {print tolower($1)}' "$TMP_SHA")"
if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Error: invalid SHA-256 checksum format returned from ${SHA256_URL}." >&2
  exit 1
fi
ACTUAL_SHA="$(calc_sha256 "$TMP_BIN" | tr '[:upper:]' '[:lower:]')"
if [[ -z "$ACTUAL_SHA" ]]; then
  echo "Error: neither sha256sum nor shasum is available to verify checksum." >&2
  exit 1
fi
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "Error: SHA-256 mismatch for ${BIN_NAME} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
  exit 1
fi
echo "      SHA-256 verified: ${ACTUAL_SHA}"

mkdir -p "$INSTALL_DIR"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "${INSTALL_DIR}/ops-agent"
echo "      Installed binary to ${INSTALL_DIR}/ops-agent"

if [[ "$DOWNLOAD_ONLY" -eq 1 ]]; then
  echo "[DONE] Download-only mode complete."
  exit 0
fi

echo "[2/4] Exchanging one-time registration token for restricted 0600 node credential..."
CRED_DIR="$(dirname "$CRED_FILE")"
mkdir -p "$CRED_DIR" /var/backups/ops-monitor
chmod 0700 "$CRED_DIR"

TLS_AGENT_ARGS=()
INSTALLED_CA_CERT=""
if [[ -n "$CA_CERT_SRC" ]]; then
  INSTALLED_CA_CERT="${CRED_DIR}/center-ca.crt"
  cp "$CA_CERT_SRC" "$INSTALLED_CA_CERT"
  chmod 0644 "$INSTALLED_CA_CERT"
  TLS_AGENT_ARGS+=(--ca-cert "$INSTALLED_CA_CERT")
fi
if [[ -n "$CERT_PIN_SHA256" ]]; then
  TLS_AGENT_ARGS+=(--cert-pin-sha256 "$CERT_PIN_SHA256")
fi

REG_FLAGS=(--server "$SERVER_URL" --cred-file "$CRED_FILE" --register-only "${TLS_AGENT_ARGS[@]}")
if [[ -n "$REGISTER_TOKEN" ]]; then
  OPS_REGISTER_TOKEN="$REGISTER_TOKEN" "${INSTALL_DIR}/ops-agent" "${REG_FLAGS[@]}"
else
  umask 077
  printf "%s\n" "$LEGACY_TOKEN" > "$CRED_FILE"
  chmod 0600 "$CRED_FILE"
  echo "      Stored legacy credential in ${CRED_FILE} (mode 0600). Recommend rotating via dashboard."
fi

FIREWALL_FLAG="false"
if [[ "$ENABLE_FIREWALL" -eq 1 ]]; then
  FIREWALL_FLAG="true"
  if [[ -z "$EMERGENCY_IPS" ]]; then
    echo "Warning: --enable-firewall set without --emergency-ips. Ensure cloud VNC rescue console is ready before applying rules." >&2
  fi
else
  echo "      Firewall defaults to monitor-only (--firewall=false) to prevent accidental SSH lockout."
fi

echo "[3/4] Installing systemd service (no secrets, no TLS skip flags in unit file)..."
EXTRA_UNIT_ARGS=""
if [[ -n "$INSTALLED_CA_CERT" ]]; then
  EXTRA_UNIT_ARGS="${EXTRA_UNIT_ARGS} --ca-cert ${INSTALLED_CA_CERT}"
fi
if [[ -n "$CERT_PIN_SHA256" ]]; then
  EXTRA_UNIT_ARGS="${EXTRA_UNIT_ARGS} --cert-pin-sha256 ${CERT_PIN_SHA256}"
fi

cat >/etc/systemd/system/ops-agent.service <<EOF
[Unit]
Description=AegisOps Monitoring & Zero-Trust Gate Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/ops-agent --server ${SERVER_URL} --cred-file ${CRED_FILE} --firewall=${FIREWALL_FLAG} --emergency-ips "${EMERGENCY_IPS}"${EXTRA_UNIT_ARGS}
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

echo "[4/4] Starting ops-agent..."
systemctl daemon-reload
systemctl enable --now ops-agent
systemctl status ops-agent --no-pager
