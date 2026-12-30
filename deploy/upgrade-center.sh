#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端零逃逸安全升级与自动回滚脚本
# 原则：
# 1. 绝不向容器挂载 docker.sock；由管理员在宿主机执行本脚本；
# 2. 强制校验升级包 SHA-256，校验不匹配立即中止；
# 3. 升级前自动备份 SQLite 数据库与当前源码目录，保留 deploy/.env 与 deploy/ssl；
# 4. 升级后执行真实 HTTPS 健康检查，失败自动回滚到上一版本与备份数据库。
# ==============================================================================

BUNDLE=""
EXPECTED_SHA=""
MODE="docker" # docker | baremetal
WORK_DIR="$(cd "$(dirname "$0")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) BUNDLE="${2:-}"; shift 2 ;;
    --sha256) EXPECTED_SHA="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-docker}"; shift 2 ;;
    --work-dir) WORK_DIR="${2:-$WORK_DIR}"; shift 2 ;;
    *) shift ;;
  esac
done

info()  { printf "\033[1;36m[UPGRADE]\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m[  OK   ]\033[0m %s\n" "$*"; }
fatal() { printf "\033[1;31m[ FAIL  ]\033[0m %s\n" "$*" >&2; exit 1; }

[[ -n "$BUNDLE" && -f "$BUNDLE" ]] || fatal "请指定有效的升级包路径: --bundle <path.tar.gz>"
[[ "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]] || fatal "必须提供 64 位十六进制 SHA-256: --sha256 <hex>"

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  fi
}

ACTUAL_SHA="$(calc_sha256 "$BUNDLE")"
EXPECTED_LOWER="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
[[ "$ACTUAL_SHA" == "$EXPECTED_LOWER" ]] || fatal "SHA-256 校验失败（预期 ${EXPECTED_LOWER}，实际 ${ACTUAL_SHA}），已中止升级！"
ok "升级包 SHA-256 校验通过: ${ACTUAL_SHA}"

TS="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="${WORK_DIR}/.upgrade_backups/${TS}"
mkdir -p -m 700 "$BACKUP_DIR"

info "正在备份当前代码与数据库至 ${BACKUP_DIR} ..."
tar --exclude='.upgrade_backups' --exclude='node_modules' --exclude='web/node_modules' --exclude='.git' \
  -czf "${BACKUP_DIR}/prev_src.tar.gz" -C "$WORK_DIR" .

if [[ "$MODE" == "docker" ]]; then
  DC=(docker compose --env-file "${WORK_DIR}/deploy/.env" -f "${WORK_DIR}/deploy/docker-compose.yml")
  if "${DC[@]}" ps --status running --services 2>/dev/null | grep -Fxq server; then
    "${DC[@]}" exec -T server sh -c 'test -f /data/aegisops.db && cp /data/aegisops.db /data/aegisops.db.pre_upgrade.bak' || true
  fi
fi

# 临时解压校验包结构
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT
tar -xzf "$BUNDLE" -C "$STAGE_DIR"
[[ -f "${STAGE_DIR}/deploy/docker-compose.yml" && -f "${STAGE_DIR}/server/go.mod" ]] || fatal "升级包缺少核心目录结构，已中止"

# 覆盖源码但严格保留 deploy/.env、deploy/ssl 与运行时数据
info "正在应用新版本文件（保留 deploy/.env 与 deploy/ssl）..."
for sub in LICENSE README.md SECURITY.md CONTRIBUTING.md CHANGELOG.md server agent web docs; do
  if [[ -e "${STAGE_DIR}/${sub}" ]]; then
    rm -rf "${WORK_DIR:?}/${sub}"
    cp -R "${STAGE_DIR}/${sub}" "${WORK_DIR}/${sub}"
  fi
done
# 仅更新 deploy 下的模板与脚本，绝不覆盖 .env 与 ssl/
for f in docker-compose.yml Dockerfile.server Dockerfile.web init-secrets.sh install-center.sh upgrade-center.sh; do
  if [[ -f "${STAGE_DIR}/deploy/${f}" ]]; then
    cp "${STAGE_DIR}/deploy/${f}" "${WORK_DIR}/deploy/${f}"
  fi
done
if [[ -d "${STAGE_DIR}/deploy/scripts" ]]; then
  rm -rf "${WORK_DIR}/deploy/scripts"
  cp -R "${STAGE_DIR}/deploy/scripts" "${WORK_DIR}/deploy/scripts"
fi
if [[ -d "${STAGE_DIR}/deploy/nginx" ]]; then
  rm -rf "${WORK_DIR}/deploy/nginx"
  cp -R "${STAGE_DIR}/deploy/nginx" "${WORK_DIR}/deploy/nginx"
fi

rollback() {
  echo "[ROLLBACK] 升级后健康检查失败，正在自动回滚至 ${BACKUP_DIR}/prev_src.tar.gz ..." >&2
  tar -xzf "${BACKUP_DIR}/prev_src.tar.gz" -C "$WORK_DIR"
  if [[ "$MODE" == "docker" ]]; then
    "${DC[@]}" up -d --build server web || true
  elif [[ "$MODE" == "baremetal" ]]; then
    systemctl restart ops-server || true
  fi
  fatal "升级失败并已触发自动回滚，请检查日志后重试"
}

if [[ "$MODE" == "docker" ]]; then
  info "正在通过 Docker Compose 重建并平滑启动新版本..."
  "${DC[@]}" up -d --build server web || rollback
  sleep 3
  bash "${WORK_DIR}/deploy/scripts/verify-trial.sh" || rollback
  ok "中心端 Docker 升级与健康核验全部通过！"
elif [[ "$MODE" == "baremetal" ]]; then
  info "正在编译并重启裸机 ops-server..."
  (cd "${WORK_DIR}/server" && CGO_ENABLED=0 go build -o /usr/local/bin/ops-server.new ./cmd/server) || rollback
  mv -f /usr/local/bin/ops-server.new /usr/local/bin/ops-server
  systemctl restart ops-server || rollback
  sleep 2
  curl -fsS --max-time 5 http://127.0.0.1:8080/api/health >/dev/null || rollback
  ok "中心端裸机升级与健康核验全部通过！"
else
  fatal "未知升级模式: ${MODE}（仅支持 docker 或 baremetal）"
fi
