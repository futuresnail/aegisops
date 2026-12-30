#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端一键安装脚本
# 安全基线：
# 1. 始终以 HTTPS/WSS 作为默认入口（空机自动生成自签引导证书，生产请替换为正式 CA 证书）；
# 2. 严禁直接 source .env（防止 DSN 括号/&/空格引发 shell 注入或语法错误），严禁打印长期密钥；
# 3. 严格按实际 OPS_PUBLIC_URL 域名 + --resolve 绑定本地地址并校验可信证书与 API JSON。
# ==============================================================================

REPO_URL="${AEGIS_REPO_URL:-https://github.com/futuresnail/aegisops.git}"
BUNDLE_URL="${AEGIS_BUNDLE_URL:-}"
BUNDLE_SHA256="${AEGIS_BUNDLE_SHA256:-}"
INSTALL_DIR="${AEGIS_INSTALL_DIR:-/opt/aegisops}"
DB_PROFILE="${AEGIS_DB_PROFILE:-}" # 留空默认 SQLite WAL；可选 mysql 或 postgres
PUBLIC_URL_INPUT="${OPS_PUBLIC_URL:-}"
PREPARE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --public-url) PUBLIC_URL_INPUT="${2:-}"; shift 2 ;;
    --db-profile) DB_PROFILE="${2:-}"; shift 2 ;;
    --bundle-url) BUNDLE_URL="${2:-}"; shift 2 ;;
    --bundle-sha256) BUNDLE_SHA256="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done

info()  { printf "\033[1;36m[AegisOps]\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m[  OK  ]\033[0m %s\n" "$*"; }
warn()  { printf "\033[1;33m[ WARN ]\033[0m %s\n" "$*"; }
fatal() { printf "\033[1;31m[ FAIL ]\033[0m %s\n" "$*" >&2; exit 1; }

# 安全读取 .env 键值（绝不执行 source，避免 MySQL 括号/& 与 PostgreSQL 空格导致语法错误）
read_env_val() {
  local key="$1"
  local file="$2"
  awk -v k="$key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      pos = index($0, "=")
      if (pos > 0 && substr($0, 1, pos - 1) == k) {
        print substr($0, pos + 1)
        exit
      }
    }
  ' "$file"
}

# 安全写入/更新 .env 键值（按字面量替换，不受 & / () / 空格影响）
set_env_val() {
  local key="$1"
  local val="$2"
  local file="$3"
  local tmp_file
  tmp_file="$(mktemp)"
  awk -v k="$key" -v v="$val" '
    BEGIN { found = 0 }
    {
      pos = index($0, "=")
      if (pos > 0 && substr($0, 1, pos - 1) == k) {
        print k "=" v
        found = 1
      } else {
        print $0
      }
    }
    END {
      if (!found) print k "=" v
    }
  ' "$file" > "$tmp_file"
  mv "$tmp_file" "$file"
  chmod 600 "$file"
}

# 判断证书是否为自签证书（subject == issuer）
is_self_signed_cert() {
  local cert="$1"
  if [[ ! -s "$cert" ]] || ! command -v openssl >/dev/null 2>&1; then
    return 1
  fi
  local subj iss
  subj="$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed 's/^subject=//')"
  iss="$(openssl x509 -in "$cert" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
  [[ -n "$subj" && "$subj" == "$iss" ]]
}

if [[ "$PREPARE_ONLY" -ne 1 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    warn "建议使用 root 或 sudo 运行此脚本（如 Docker 需要 root 权限）。"
  fi

  # 1. 检查或安装 Docker / Docker Compose
  if ! command -v docker >/dev/null 2>&1; then
    info "未检测到 Docker，正在自动安装 Docker..."
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL https://get.docker.com | sh
    else
      fatal "请先安装 curl 或手动安装 Docker 后重试。"
    fi
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi

  if ! docker compose version >/dev/null 2>&1; then
    fatal "未检测到 docker compose 插件，请升级 Docker 至 24+ 或安装 docker-compose-plugin。"
  fi
  ok "Docker 与 Docker Compose 环境就绪"
fi

# 2. 定位或拉取项目源码（支持优先 --bundle-url 直下 .tar.gz + SHA-256 校验，无需 git）
if [[ -f "./deploy/docker-compose.yml" && -f "./deploy/init-secrets.sh" ]]; then
  WORK_DIR="$(pwd)"
  info "检测到当前目录已是 AegisOps 项目：${WORK_DIR}"
else
  WORK_DIR="$INSTALL_DIR"
  if [[ ! -d "$WORK_DIR/.git" && ! -f "$WORK_DIR/deploy/docker-compose.yml" ]]; then
    if [[ -n "$BUNDLE_URL" ]]; then
      info "正在从 ${BUNDLE_URL} 下载发布包至 ${WORK_DIR} ..."
      mkdir -p -m 700 "$WORK_DIR"
      TMP_BUNDLE="$(mktemp /tmp/aegisops-bundle.XXXXXX.tar.gz)"
      curl -fsSL "$BUNDLE_URL" -o "$TMP_BUNDLE" || fatal "下载发布包失败: ${BUNDLE_URL}"
      if [[ -n "$BUNDLE_SHA256" ]]; then
        ACTUAL_SHA="$(sha256sum "$TMP_BUNDLE" 2>/dev/null | awk '{print tolower($1)}' || shasum -a 256 "$TMP_BUNDLE" | awk '{print tolower($1)}')"
        EXPECTED_SHA="$(printf '%s' "$BUNDLE_SHA256" | tr '[:upper:]' '[:lower:]')"
        [[ "$ACTUAL_SHA" == "$EXPECTED_SHA" ]] || { rm -f "$TMP_BUNDLE"; fatal "发布包 SHA-256 不匹配（预期 ${EXPECTED_SHA}，实际 ${ACTUAL_SHA}）"; }
      fi
      tar --no-same-owner -xzf "$TMP_BUNDLE" -C "$WORK_DIR"
      rm -f "$TMP_BUNDLE"
    else
      if ! command -v git >/dev/null 2>&1; then
        fatal "未检测到 git，请先安装 git（apt/yum install -y git）或使用 --bundle-url 指定发布包地址。"
      fi
      info "正在拉取项目源码至 ${WORK_DIR} ..."
      git clone --depth=1 "$REPO_URL" "$WORK_DIR"
    fi
  fi
fi

cd "$WORK_DIR"

# 3. 确定对外 HTTPS 访问地址（确保访问地址、OPS_PUBLIC_URL、证书 SAN 与安装输出完全一致）
if [[ -n "$PUBLIC_URL_INPUT" ]]; then
  RESOLVED_PUBLIC_URL="${PUBLIC_URL_INPUT%/}"
else
  PUBLIC_IP=""
  if [[ "$PREPARE_ONLY" -ne 1 ]]; then
    PUBLIC_IP="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || true)"
  fi
  LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  ACCESS_HOST="${PUBLIC_IP:-$LOCAL_IP}"
  RESOLVED_PUBLIC_URL="https://${ACCESS_HOST}"
fi

case "$RESOLVED_PUBLIC_URL" in
  https://*) ;;
  http://127.0.0.1*|http://localhost*)
    warn "检测到仅本机回环 HTTP 地址 ${RESOLVED_PUBLIC_URL}；请确保仅用于本地调试或前端有外部 TLS 反代。"
    ;;
  *)
    fatal "拒绝将公网明文 HTTP 地址用作 OPS_PUBLIC_URL (${RESOLVED_PUBLIC_URL})，请配置 https:// 域名或 IP。"
    ;;
esac

# 4. 初始化随机强密码与加密密钥（写入 deploy/.env，权限 600，绝不 source、绝不回显密钥）
info "正在初始化随机强密码与加密密钥..."
bash deploy/init-secrets.sh --public-url "$RESOLVED_PUBLIC_URL"

ENV_FILE="$WORK_DIR/deploy/.env"
if [[ -n "$PUBLIC_URL_INPUT" ]]; then
  set_env_val "OPS_PUBLIC_URL" "$RESOLVED_PUBLIC_URL" "$ENV_FILE"
fi

# 升级兼容：若已有 .env 缺少 OPS_NGINX_RELOAD_TOKEN，自动生成随机 48 位十六进制令牌并安全写入（不打印）
if [[ -z "$(read_env_val "OPS_NGINX_RELOAD_TOKEN" "$ENV_FILE")" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    NEW_RELOAD_TOKEN="$(openssl rand -hex 24)"
  else
    NEW_RELOAD_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  set_env_val "OPS_NGINX_RELOAD_TOKEN" "$NEW_RELOAD_TOKEN" "$ENV_FILE"
  info "已为现有 ${ENV_FILE} 安全补齐 OPS_NGINX_RELOAD_TOKEN (权限 600，未回显)"
fi

# 升级兼容：若已有 .env 缺少 OPS_TRUSTED_PROXIES，显式补齐仅信任回环与 Compose 固定 web 入口 IP
if [[ -z "$(read_env_val "OPS_TRUSTED_PROXIES" "$ENV_FILE")" ]]; then
  set_env_val "OPS_TRUSTED_PROXIES" "127.0.0.1,::1,172.30.240.10" "$ENV_FILE"
  info "已为现有 ${ENV_FILE} 补齐显式可信代理白名单 OPS_TRUSTED_PROXIES=127.0.0.1,::1,172.30.240.10"
fi

case "$DB_PROFILE" in
  "")
    EXISTING_DRIVER="$(read_env_val "OPS_DB_DRIVER" "$ENV_FILE")"
    if [[ -z "$EXISTING_DRIVER" ]]; then
      set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
      set_env_val "OPS_DB_DRIVER" "sqlite" "$ENV_FILE"
      set_env_val "OPS_DB_DSN" "/data/aegisops.db" "$ENV_FILE"
    else
      info "未指定 AEGIS_DB_PROFILE，保留现有数据库配置: OPS_DB_DRIVER=${EXISTING_DRIVER}"
    fi
    ;;
  "sqlite")
    set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "sqlite" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "/data/aegisops.db" "$ENV_FILE"
    ;;
  "mysql")
    MYSQL_PW="$(read_env_val "MYSQL_PASSWORD" "$ENV_FILE")"
    MYSQL_DB="$(read_env_val "MYSQL_DATABASE" "$ENV_FILE")"
    MYSQL_USR="$(read_env_val "MYSQL_USER" "$ENV_FILE")"
    MYSQL_DB="${MYSQL_DB:-ops_monitor}"
    MYSQL_USR="${MYSQL_USR:-ops_monitor}"
    set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "mysql" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "${MYSQL_USR}:${MYSQL_PW}@tcp(mysql:3306)/${MYSQL_DB}?charset=utf8mb4&parseTime=True&loc=Local" "$ENV_FILE"
    ;;
  "postgres")
    PG_PW="$(read_env_val "PG_PASSWORD" "$ENV_FILE")"
    PG_DB="$(read_env_val "PG_DATABASE" "$ENV_FILE")"
    PG_USR="$(read_env_val "PG_USER" "$ENV_FILE")"
    PG_DB="${PG_DB:-ops_monitor}"
    PG_USR="${PG_USR:-ops_monitor}"
    set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "postgres" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "host=postgres user=${PG_USR} password=${PG_PW} dbname=${PG_DB} port=5432 sslmode=disable TimeZone=Asia/Shanghai" "$ENV_FILE"
    ;;
  *)
    fatal "不支持的数据库配置 AEGIS_DB_PROFILE=${DB_PROFILE}（支持留空/sqlite、mysql、postgres）。"
    ;;
esac

EFFECTIVE_PUBLIC_URL="$(read_env_val "OPS_PUBLIC_URL" "$ENV_FILE")"
EFFECTIVE_PUBLIC_URL="${EFFECTIVE_PUBLIC_URL:-$RESOLVED_PUBLIC_URL}"
EFFECTIVE_DB_DRIVER="$(read_env_val "OPS_DB_DRIVER" "$ENV_FILE")"
EFFECTIVE_DB_MODE="$(read_env_val "OPS_DB_MODE" "$ENV_FILE")"
EFFECTIVE_DB_MODE="${EFFECTIVE_DB_MODE:-create}"
EFFECTIVE_ADMIN_USER="$(read_env_val "OPS_ADMIN_USER" "$ENV_FILE")"

# 仅当内置数据库模式 (OPS_DB_MODE=create) 且驱动为 mysql/postgres 时启用对应 Compose profile；
# 外部数据库模式 (OPS_DB_MODE=existing) 绝不误启本地数据库容器。
EFFECTIVE_COMPOSE_PROFILE=""
if [[ "$EFFECTIVE_DB_MODE" == "create" ]]; then
  if [[ "$EFFECTIVE_DB_DRIVER" == "mysql" || "$EFFECTIVE_DB_DRIVER" == "postgres" ]]; then
    EFFECTIVE_COMPOSE_PROFILE="$EFFECTIVE_DB_DRIVER"
  fi
fi

# 5. 确保 TLS 证书就绪（若 deploy/ssl/server.crt 不存在则自动签发带对应主机名/IP SAN 的自签引导证书）
CERT_PATH="$WORK_DIR/deploy/ssl/server.crt"
KEY_PATH="$WORK_DIR/deploy/ssl/server.key"
if [[ ! -s "$CERT_PATH" || ! -s "$KEY_PATH" ]]; then
  bash deploy/scripts/init-tls.sh --ssl-dir "$WORK_DIR/deploy/ssl" --host "$EFFECTIVE_PUBLIC_URL"
else
  ok "检测到已放置的 TLS 证书: deploy/ssl/server.crt"
fi

CERT_IS_SELF_SIGNED=0
if is_self_signed_cert "$CERT_PATH"; then
  CERT_IS_SELF_SIGNED=1
fi

if [[ "$PREPARE_ONLY" -eq 1 ]]; then
  ok "prepare-only 模式完成：ENV=${ENV_FILE}, DB=${EFFECTIVE_DB_DRIVER}, DB_MODE=${EFFECTIVE_DB_MODE}, COMPOSE_PROFILE=${EFFECTIVE_COMPOSE_PROFILE:-none}, URL=${EFFECTIVE_PUBLIC_URL}, SELF_SIGNED=${CERT_IS_SELF_SIGNED}"
  exit 0
fi

# 6. 构建并启动中心端服务
info "正在构建并启动 AegisOps 中心端容器（首次编译约需 1-2 分钟）..."
if [[ -n "$EFFECTIVE_COMPOSE_PROFILE" ]]; then
  docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml --profile "$EFFECTIVE_COMPOSE_PROFILE" up -d --build
else
  docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml up -d --build
fi

# 7. 严格健康检查：按实际 OPS_PUBLIC_URL 域名 + --resolve 绑定本地 127.0.0.1 并校验可信证书
URL_NO_SCHEME="${EFFECTIVE_PUBLIC_URL#https://}"
URL_NO_SCHEME="${URL_NO_SCHEME#http://}"
HOST_PORT="${URL_NO_SCHEME%%/*}"
HEALTH_HOST="${HOST_PORT%%:*}"
if [[ "$HOST_PORT" == *:* ]]; then
  HEALTH_PORT="${HOST_PORT##*:}"
elif [[ "$EFFECTIVE_PUBLIC_URL" == http://* ]]; then
  HEALTH_PORT="80"
else
  HEALTH_PORT="443"
fi

HEALTH_ARGS=(
  --url "${EFFECTIVE_PUBLIC_URL}/api/health"
  --resolve "${HEALTH_HOST}:${HEALTH_PORT}:127.0.0.1"
  --timeout 5
)
if [[ "$EFFECTIVE_PUBLIC_URL" == https://* && "$CERT_IS_SELF_SIGNED" -eq 1 ]]; then
  # 自签引导证书（无论首次还是二次重装）仍使用 --cacert 严格校验签名与主机名 SAN，不使用 -k 禁用校验
  HEALTH_ARGS+=(--cacert "$CERT_PATH")
fi

info "正在执行中心端真实 API 健康检查 (${EFFECTIVE_PUBLIC_URL}/api/health -> 127.0.0.1:${HEALTH_PORT})..."
READY=0
for _ in $(seq 1 30); do
  if bash deploy/scripts/check-health.sh "${HEALTH_ARGS[@]}" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "$READY" -ne 1 ]]; then
  bash deploy/scripts/check-health.sh "${HEALTH_ARGS[@]}" || true
  fatal "中心端健康检查未通过。请执行 docker compose --env-file deploy/.env -f deploy/docker-compose.yml logs --tail=100 排查。"
fi

if [[ -f "${WORK_DIR}/deploy/scripts/aegisops-cli.sh" && -w "/usr/local/bin" ]]; then
  cp "${WORK_DIR}/deploy/scripts/aegisops-cli.sh" /usr/local/bin/aegisops
  chmod 755 /usr/local/bin/aegisops
fi

EFFECTIVE_ADMIN_PASS="$(read_env_val "OPS_ADMIN_PASS" "$ENV_FILE")"

echo ""
echo "========================================================================"
printf "\033[1;32m  AegisOps 海滩云卫 · 中心端安装并健康校验通过！\033[0m\n"
echo "========================================================================"
echo "  访问地址 (HTTPS) : ${EFFECTIVE_PUBLIC_URL}"
echo "  随机管理员账号   : ${EFFECTIVE_ADMIN_USER}"
echo "  随机管理员密码   : ${EFFECTIVE_ADMIN_PASS}"
echo "  数据库引擎       : ${EFFECTIVE_DB_DRIVER:-sqlite}"
echo "  密钥配置文件     : ${ENV_FILE} (权限 600，请妥善保存)"
if [[ "$CERT_IS_SELF_SIGNED" -eq 1 ]]; then
  echo "  TLS 证书状态     : 自签引导证书（首次登录后可在「系统设置 -> SSL 证书管理」切换正式证书）"
else
  echo "  TLS 证书状态     : 已加载 CA 签发证书 (deploy/ssl/server.crt)"
fi
echo "------------------------------------------------------------------------"
echo "  快捷管理菜单     : aegisops           （查看入口/状态/日志/重启）"
echo "  首登 6 位引导码  : aegisops otp       （登录页触发发送后执行）"
echo "  重查账号与密码   : aegisops pass"
echo "------------------------------------------------------------------------"
echo "  下一步建议："
echo "  1. 通过 HTTPS 打开控制台，使用上方随机账号密码与 aegisops otp 引导码完成登录；"
echo "  2. 进入「系统设置」绑定 TOTP 2FA、配置 SMTP 邮箱或短信网关并按需修改初始密码；"
echo "  3. 进入「服务器节点 -> 添加节点」生成短期一次性注册命令，纳管受控 Linux 主机。"
echo "========================================================================"
