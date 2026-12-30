#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 本机 1 行远程部署脚本（用于私有仓库阶段一键部署至测试机）
# 用法：bash deploy/remote-deploy.sh ubuntu@你的服务器IP [https://你的域名或IP]
# ==============================================================================

TARGET="${1:-}"
PUBLIC_URL="${2:-}"
BUNDLE="${3:-dist/aegisops-src-v0.1.1.tar.gz}"

if [[ -z "$TARGET" ]]; then
  echo "用法: bash deploy/remote-deploy.sh <user@server-ip> [https://domain-or-ip] [bundle.tar.gz]"
  exit 1
fi
[[ -f "$BUNDLE" ]] || { echo "未找到源码包: ${BUNDLE}"; exit 1; }
[[ -f "${BUNDLE}.sha256" ]] || { echo "未找到校验文件: ${BUNDLE}.sha256"; exit 1; }

BUNDLE_BASE="$(basename "$BUNDLE")"
echo "[1/3] 正在上传 ${BUNDLE_BASE} 与校验文件至 ${TARGET}:/tmp/ ..."
scp "$BUNDLE" "${BUNDLE}.sha256" "${TARGET}:/tmp/"

echo "[2/3] 正在远端校验 SHA-256、解压并执行一键安装..."
REMOTE_ENV=""
if [[ -n "$PUBLIC_URL" ]]; then
  REMOTE_ENV="OPS_PUBLIC_URL='${PUBLIC_URL}'"
fi

ssh -t "$TARGET" "set -euo pipefail
  cd /tmp
  sha256sum -c '${BUNDLE_BASE}.sha256'
  sudo mkdir -p -m 700 /opt/aegisops
  sudo tar --no-same-owner -xzf '${BUNDLE_BASE}' -C /opt/aegisops
  rm -f '/tmp/${BUNDLE_BASE}' '/tmp/${BUNDLE_BASE}.sha256'
  cd /opt/aegisops
  sudo ${REMOTE_ENV} bash deploy/install-center.sh
"
echo "[3/3] 远程一键部署流程已结束！"
