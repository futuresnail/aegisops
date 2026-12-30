#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 首次部署 TLS 引导证书初始化脚本
# 若 deploy/ssl/server.crt 与 server.key 不存在，自动签发带 SAN 的自签证书，
# 确保空机默认部署可直接以 HTTPS/WSS 启动（绝不在公网降级为明文 HTTP）。
# 生产环境上线后请将正式 CA 证书覆盖至 deploy/ssl/server.crt 与 server.key。
# ==============================================================================

SSL_DIR="$(cd "$(dirname "$0")/.." && pwd)/ssl"
HOST_NAME="localhost"
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ssl-dir) SSL_DIR="${2:-}"; shift 2 ;;
    --host) HOST_NAME="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) shift ;;
  esac
done

mkdir -p "$SSL_DIR"
CERT_FILE="${SSL_DIR}/server.crt"
KEY_FILE="${SSL_DIR}/server.key"

if [[ -s "$CERT_FILE" && -s "$KEY_FILE" && "$FORCE" -ne 1 ]]; then
  echo "[TLS] 已检测到现有证书 ${CERT_FILE}，跳过引导生成。"
  exit 0
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: 未检测到 openssl，无法自动生成引导 TLS 证书。请安装 openssl 或手动放置 ${CERT_FILE} 与 ${KEY_FILE}。" >&2
  exit 1
fi

SAN_ENTRIES="DNS:localhost,IP:127.0.0.1"
CLEAN_HOST="${HOST_NAME#https://}"
CLEAN_HOST="${CLEAN_HOST#http://}"
CLEAN_HOST="${CLEAN_HOST%%/*}"
CLEAN_HOST="${CLEAN_HOST%%:*}"

if [[ -n "$CLEAN_HOST" && "$CLEAN_HOST" != "localhost" && "$CLEAN_HOST" != "127.0.0.1" ]]; then
  if [[ "$CLEAN_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    SAN_ENTRIES="${SAN_ENTRIES},IP:${CLEAN_HOST}"
  else
    SAN_ENTRIES="${SAN_ENTRIES},DNS:${CLEAN_HOST}"
  fi
fi

umask 077
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout "$KEY_FILE" \
  -out "$CERT_FILE" \
  -subj "/CN=${CLEAN_HOST:-localhost}/O=AegisOps Bootstrap" \
  -addext "subjectAltName=${SAN_ENTRIES}" >/dev/null 2>&1

chmod 600 "$KEY_FILE"
chmod 644 "$CERT_FILE"
echo "[TLS] 已生成首次部署自签引导证书: ${CERT_FILE} (SAN=${SAN_ENTRIES})"
echo "[TLS] 注意: 自签证书仅用于首次空机初始化，生产环境请替换为受信任 CA 证书后再对外开放。"
