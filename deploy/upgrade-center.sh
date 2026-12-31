#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端零逃逸安全升级与自动回滚脚本
# 原则：
# 1. 【官方强烈推荐】默认采用「零编译预构建镜像」升级（docker compose pull + up -d --no-build），
#    5 秒平滑完成、几乎不占内存，彻底杜绝 2G/4G 小内存服务器源码编译 OOM 假死；
# 2. 绝不向容器挂载 docker.sock；由管理员在宿主机执行本脚本；
# 3. 升级前自动备份 SQLite 数据库（与离线包源码目录），严格保留 deploy/.env 与 deploy/ssl；
# 4. 升级后执行真实 HTTPS 健康检查，失败自动回滚到上一版本；
# 5. 离线源码包模式（--bundle + --sha256）强制校验 SHA-256，且改为低内存串行构建（先 server 后 web）。
#
# 用法示例：
#   方式 1（强烈推荐 · 零编译极速升级）：
#     bash deploy/upgrade-center.sh                        # 默认拉取 latest 预构建镜像
#     bash deploy/upgrade-center.sh --image-tag v0.1.5     # 升级到指定版本镜像
#   方式 2（离线源码包升级 · 串行低内存编译）：
#     bash deploy/upgrade-center.sh --bundle /tmp/aegisops-v0.1.5.tar.gz --sha256 <64位hex>
# ==============================================================================

IMAGE_TAG=""
BUNDLE=""
EXPECTED_SHA=""
MODE="docker" # docker | baremetal
WORK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REGISTRY_PREFIX="${OPS_IMAGE_REGISTRY:-ghcr.io/futuresnail}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image-tag) IMAGE_TAG="${2:-}"; shift 2 ;;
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

DC=(docker compose --env-file "${WORK_DIR}/deploy/.env" -f "${WORK_DIR}/deploy/docker-compose.yml")

backup_sqlite_db() {
  if [[ "$MODE" == "docker" ]]; then
    if "${DC[@]}" ps --status running --services 2>/dev/null | grep -Fxq server; then
      "${DC[@]}" exec -T server sh -c 'test -f /data/aegisops.db && cp /data/aegisops.db /data/aegisops.db.pre_upgrade.bak' || true
    fi
  fi
}

# ------------------------------------------------------------------------------
# 模式 A（默认 · 官方强烈推荐）：零编译预构建镜像升级
# ------------------------------------------------------------------------------
if [[ -z "$BUNDLE" && "$MODE" == "docker" ]]; then
  TAG="${IMAGE_TAG:-latest}"
  SERVER_IMG="${REGISTRY_PREFIX}/aegisops-server:${TAG}"
  WEB_IMG="${REGISTRY_PREFIX}/aegisops-web:${TAG}"

  info "【零编译模式】准备拉取官方预构建镜像并平滑升级至 ${TAG}（不消耗本机编译内存）..."
  backup_sqlite_db

  PREV_SERVER_IMG="$(docker inspect --format='{{.Config.Image}}' ops-server 2>/dev/null || true)"
  PREV_WEB_IMG="$(docker inspect --format='{{.Config.Image}}' ops-web 2>/dev/null || true)"

  rollback_image() {
    echo "[ROLLBACK] 升级后健康检查失败，正在自动回滚至升级前镜像..." >&2
    if [[ -n "$PREV_SERVER_IMG" && -n "$PREV_WEB_IMG" ]]; then
      OPS_SERVER_IMAGE="$PREV_SERVER_IMG" OPS_WEB_IMAGE="$PREV_WEB_IMG" "${DC[@]}" up -d --no-build server web || true
    fi
    fatal "零编译升级失败并已触发自动回滚，请检查容器日志后重试"
  }

  OPS_SERVER_IMAGE="$SERVER_IMG" OPS_WEB_IMAGE="$WEB_IMG" "${DC[@]}" pull server web || fatal "拉取预构建镜像失败（${SERVER_IMG} / ${WEB_IMG}），请检查网络或改用 --bundle 离线包升级"
  OPS_SERVER_IMAGE="$SERVER_IMG" OPS_WEB_IMAGE="$WEB_IMG" "${DC[@]}" up -d --no-build server web || rollback_image

  # 同步记录版本到 deploy/.env（仅当指定了明确版本号如 v0.1.5 时）
  if [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && -f "${WORK_DIR}/deploy/.env" ]]; then
    if grep -q '^OPS_CENTER_VERSION=' "${WORK_DIR}/deploy/.env"; then
      sed -i.bak "s/^OPS_CENTER_VERSION=.*/OPS_CENTER_VERSION=${TAG}/" "${WORK_DIR}/deploy/.env" && rm -f "${WORK_DIR}/deploy/.env.bak"
    else
      printf "\nOPS_CENTER_VERSION=%s\n" "$TAG" >> "${WORK_DIR}/deploy/.env"
    fi
  fi

  sleep 3
  bash "${WORK_DIR}/deploy/scripts/verify-trial.sh" || rollback_image
  ok "中心端零编译预构建镜像升级（${TAG}）与健康核验全部通过！"
  exit 0
fi

# ------------------------------------------------------------------------------
# 模式 B：离线源码包升级（强制 SHA-256 校验 + 串行低内存构建）
# ------------------------------------------------------------------------------
[[ -n "$BUNDLE" && -f "$BUNDLE" ]] || fatal "请指定有效的升级包路径: --bundle <path.tar.gz>（或去掉 --bundle 使用推荐的零编译镜像升级）"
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

backup_sqlite_db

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
    "${DC[@]}" build server || true
    "${DC[@]}" build web || true
    "${DC[@]}" up -d --no-build server web || true
  elif [[ "$MODE" == "baremetal" ]]; then
    systemctl restart ops-server || true
  fi
  fatal "升级失败并已触发自动回滚，请检查日志后重试"
}

if [[ "$MODE" == "docker" ]]; then
  info "正在通过 Docker Compose 串行低内存构建（先 server 后 web，防止小内存服务器 OOM）..."
  "${DC[@]}" build server || rollback
  "${DC[@]}" build web || rollback
  "${DC[@]}" up -d --no-build server web || rollback
  sleep 3
  bash "${WORK_DIR}/deploy/scripts/verify-trial.sh" || rollback
  ok "中心端 Docker 升级与健康核验全部通过！"
elif [[ "$MODE" == "baremetal" ]]; then
  info "正在编译并重启裸机 ops-server..."
  (cd "${WORK_DIR}/server" && GOMAXPROCS=1 GOGC=50 CGO_ENABLED=0 go build -o /usr/local/bin/ops-server.new ./cmd/server) || rollback
  mv -f /usr/local/bin/ops-server.new /usr/local/bin/ops-server
  systemctl restart ops-server || rollback
  sleep 2
  curl -fsS --max-time 5 http://127.0.0.1:8080/api/health >/dev/null || rollback
  ok "中心端裸机升级与健康核验全部通过！"
else
  fatal "未知升级模式: ${MODE}（仅支持 docker 或 baremetal）"
fi
