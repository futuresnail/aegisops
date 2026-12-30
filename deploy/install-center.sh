#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端一键安装脚本（默认零依赖裸机极速安装，可选 Docker）
# 安全基线：
# 1. 默认 native 模式：直接运行静态 Go 单二进制 + systemd + 原生 HTTPS 热重载，
#    不强制安装 Docker / Go / Node.js / Nginx，内存占用仅 ~40-60 MB；
# 2. 可选 --mode docker：通过 Docker Compose 编排（适合已有 Docker 或需内置 MySQL/PG 容器）；
# 3. 严禁直接 source .env（防止 DSN 括号/&/空格引发 shell 注入或语法错误），严禁打印长期密钥；
# 4. 严格按实际 OPS_PUBLIC_URL 域名 + --resolve 绑定本地地址并校验可信证书与 API JSON。
# ==============================================================================

RELEASE_VERSION="${AEGIS_VERSION:-v0.1.1}"
REPO_SLUG="${AEGIS_REPO_SLUG:-futuresnail/aegisops}"
REPO_URL="${AEGIS_REPO_URL:-https://github.com/${REPO_SLUG}.git}"
INSTALL_MODE="${AEGIS_INSTALL_MODE:-native}" # native (默认，不强制 Docker) | docker
BUNDLE_URL="${AEGIS_BUNDLE_URL:-}"
BUNDLE_SHA256="${AEGIS_BUNDLE_SHA256:-}"
INSTALL_DIR="${AEGIS_INSTALL_DIR:-/opt/aegisops}"
DB_PROFILE="${AEGIS_DB_PROFILE:-}" # 留空默认 SQLite WAL；docker 模式可选 mysql 或 postgres
PUBLIC_URL_INPUT="${OPS_PUBLIC_URL:-}"
LISTEN_PORT_INPUT="${AEGIS_PORT:-}"
PREPARE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --mode) INSTALL_MODE="${2:-native}"; shift 2 ;;
    --docker) INSTALL_MODE="docker"; shift ;;
    --native) INSTALL_MODE="native"; shift ;;
    --version) RELEASE_VERSION="${2:-$RELEASE_VERSION}"; shift 2 ;;
    --port) LISTEN_PORT_INPUT="${2:-}"; shift 2 ;;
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

case "$INSTALL_MODE" in
  native|docker) ;;
  *) fatal "不支持的安装模式 --mode ${INSTALL_MODE}（可选 native 或 docker）。" ;;
esac

# 安全读取 .env 键值（绝不执行 source，避免 MySQL 括号/& 与 PostgreSQL 空格导致语法错误）
read_env_val() {
  local key="$1"
  local file="$2"
  [[ -f "$file" ]] || return 0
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

detect_arch() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) fatal "暂不支持的 CPU 架构: ${m}（支持 amd64 / arm64）" ;;
  esac
}

port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE "(^|:)${port}$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tln 2>/dev/null | awk '{print $4}' | grep -qE "(^|:)${port}$"
  else
    return 1
  fi
}

sha256_file() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  fi
}

# 若 --prepare-only 且未显式指定模式，保留原有 docker 兼容测试行为
if [[ "$PREPARE_ONLY" -eq 1 && -z "${AEGIS_INSTALL_MODE:-}" && -f "./deploy/docker-compose.yml" ]]; then
  INSTALL_MODE="docker"
fi

if [[ "$PREPARE_ONLY" -ne 1 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    warn "建议使用 root 或 sudo 运行此脚本（写入 /opt/aegisops、systemd 服务与 443 端口需要权限）。"
  fi
  command -v curl >/dev/null 2>&1 || fatal "未检测到 curl，请先安装 curl。"
  command -v tar >/dev/null 2>&1 || fatal "未检测到 tar，请先安装 tar。"
fi

# 1. 环境准备：仅 docker 模式才检查或安装 Docker；native 模式完全不需要 Docker
if [[ "$PREPARE_ONLY" -ne 1 && "$INSTALL_MODE" == "docker" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    info "Docker 模式：未检测到 Docker，正在尝试自动安装..."
    curl -fsSL https://get.docker.com | sh || fatal "Docker 自动安装失败（OpenCloudOS/CentOS 可先执行 dnf install -y docker docker-compose-plugin，或改用默认裸机模式 --native）。"
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi
  if ! docker compose version >/dev/null 2>&1; then
    fatal "未检测到 docker compose 插件，请安装 docker-compose-plugin 或改用默认裸机模式 --native。"
  fi
  ok "Docker 与 Docker Compose 环境就绪"
fi

# 2. 获取程序包（native 模式优先直接下载预编译单二进制包，10 秒装完；docker 模式拉源码或源码包）
if [[ "$INSTALL_MODE" == "native" ]]; then
  ARCH="$(detect_arch)"
  if [[ -x "./bin/aegisops-server" && -f "./deploy/init-secrets.sh" ]]; then
    WORK_DIR="$(pwd)"
    info "检测到当前目录已是 AegisOps 裸机发布包：${WORK_DIR}"
  else
    WORK_DIR="$INSTALL_DIR"
    mkdir -p -m 750 "$WORK_DIR"
    if [[ -z "$BUNDLE_URL" ]]; then
      BUNDLE_URL="https://github.com/${REPO_SLUG}/releases/download/${RELEASE_VERSION}/aegisops-linux-${ARCH}-${RELEASE_VERSION}.tar.gz"
    fi
    info "正在下载 AegisOps ${RELEASE_VERSION} 零依赖裸机发布包 (${ARCH}) ..."
    TMP_BUNDLE="$(mktemp /tmp/aegisops-native.XXXXXX.tar.gz)"
    curl -fsSL "$BUNDLE_URL" -o "$TMP_BUNDLE" || {
      rm -f "$TMP_BUNDLE"
      fatal "下载发布包失败: ${BUNDLE_URL}"
    }
    if [[ -z "$BUNDLE_SHA256" ]]; then
      TMP_SHA="$(mktemp /tmp/aegisops-native.XXXXXX.sha256)"
      if curl -fsSL "${BUNDLE_URL}.sha256" -o "$TMP_SHA" 2>/dev/null; then
        BUNDLE_SHA256="$(awk '{print $1}' "$TMP_SHA" | head -n 1)"
      fi
      rm -f "$TMP_SHA"
    fi
    if [[ -n "$BUNDLE_SHA256" ]]; then
      ACTUAL_SHA="$(sha256_file "$TMP_BUNDLE")"
      EXPECTED_SHA="$(printf '%s' "$BUNDLE_SHA256" | tr '[:upper:]' '[:lower:]')"
      [[ "$ACTUAL_SHA" == "$EXPECTED_SHA" ]] || {
        rm -f "$TMP_BUNDLE"
        fatal "发布包 SHA-256 校验失败（预期 ${EXPECTED_SHA}，实际 ${ACTUAL_SHA}）"
      }
      ok "发布包 SHA-256 校验通过"
    fi
    tar --no-same-owner -xzf "$TMP_BUNDLE" -C "$WORK_DIR"
    rm -f "$TMP_BUNDLE"
    chmod 755 "$WORK_DIR/bin/aegisops-server"
    ok "裸机程序包已解压至 ${WORK_DIR}"
  fi
else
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
          ACTUAL_SHA="$(sha256_file "$TMP_BUNDLE")"
          EXPECTED_SHA="$(printf '%s' "$BUNDLE_SHA256" | tr '[:upper:]' '[:lower:]')"
          [[ "$ACTUAL_SHA" == "$EXPECTED_SHA" ]] || { rm -f "$TMP_BUNDLE"; fatal "发布包 SHA-256 不匹配（预期 ${EXPECTED_SHA}，实际 ${ACTUAL_SHA}）"; }
        fi
        tar --no-same-owner -xzf "$TMP_BUNDLE" -C "$WORK_DIR"
        rm -f "$TMP_BUNDLE"
      else
        command -v git >/dev/null 2>&1 || fatal "未检测到 git，请先安装 git 或改用默认裸机模式（无需 git 与 Docker）。"
        info "正在拉取项目源码至 ${WORK_DIR} ..."
        git clone --depth=1 "$REPO_URL" "$WORK_DIR"
      fi
    fi
  fi
fi

cd "$WORK_DIR"

# 3. 确定对外 HTTPS 访问地址与端口（native 模式自动避让已占用的 443 端口）
LISTEN_PORT="${LISTEN_PORT_INPUT:-443}"
if [[ -n "$PUBLIC_URL_INPUT" ]]; then
  RESOLVED_PUBLIC_URL="${PUBLIC_URL_INPUT%/}"
  URL_STRIP="${RESOLVED_PUBLIC_URL#https://}"
  URL_STRIP="${URL_STRIP#http://}"
  HP="${URL_STRIP%%/*}"
  if [[ "$HP" == *:* ]]; then
    LISTEN_PORT="${HP##*:}"
  fi
else
  PUBLIC_IP=""
  if [[ "$PREPARE_ONLY" -ne 1 ]]; then
    PUBLIC_IP="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || true)"
  fi
  LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  ACCESS_HOST="${PUBLIC_IP:-$LOCAL_IP}"
  if [[ "$INSTALL_MODE" == "native" && "$PREPARE_ONLY" -ne 1 && -z "$LISTEN_PORT_INPUT" ]]; then
    # 检查 443 是否已被其他进程（如现有 Nginx）占用；若不是本服务自身占用则自动改用 8443
    if port_in_use 443 && ! systemctl is-active --quiet aegisops-center 2>/dev/null; then
      LISTEN_PORT="8443"
      warn "检测到本机 443 端口已被其他服务占用，自动改用 HTTPS 端口 8443（也可通过 --port 指定）。"
    fi
  fi
  if [[ "$LISTEN_PORT" == "443" ]]; then
    RESOLVED_PUBLIC_URL="https://${ACCESS_HOST}"
  else
    RESOLVED_PUBLIC_URL="https://${ACCESS_HOST}:${LISTEN_PORT}"
  fi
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
info "正在初始化随机管理员账号、强密码与加密密钥..."
bash deploy/init-secrets.sh --public-url "$RESOLVED_PUBLIC_URL"

ENV_FILE="$WORK_DIR/deploy/.env"
set_env_val "AEGIS_INSTALL_MODE" "$INSTALL_MODE" "$ENV_FILE"
if [[ -n "$PUBLIC_URL_INPUT" || "$INSTALL_MODE" == "native" ]]; then
  if [[ -n "$PUBLIC_URL_INPUT" || -z "$(read_env_val "OPS_PUBLIC_URL" "$ENV_FILE")" ]]; then
    set_env_val "OPS_PUBLIC_URL" "$RESOLVED_PUBLIC_URL" "$ENV_FILE"
  fi
fi

if [[ -z "$(read_env_val "OPS_NGINX_RELOAD_TOKEN" "$ENV_FILE")" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    NEW_RELOAD_TOKEN="$(openssl rand -hex 24)"
  else
    NEW_RELOAD_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  set_env_val "OPS_NGINX_RELOAD_TOKEN" "$NEW_RELOAD_TOKEN" "$ENV_FILE"
fi

if [[ -z "$(read_env_val "OPS_TRUSTED_PROXIES" "$ENV_FILE")" ]]; then
  set_env_val "OPS_TRUSTED_PROXIES" "127.0.0.1,::1,172.30.240.10" "$ENV_FILE"
fi

if [[ "$INSTALL_MODE" == "native" ]]; then
  mkdir -p -m 700 "$WORK_DIR/data" "$WORK_DIR/data/upgrades" "$WORK_DIR/downloads" "$WORK_DIR/deploy/ssl"
  EXISTING_DRIVER="$(read_env_val "OPS_DB_DRIVER" "$ENV_FILE")"
  if [[ -z "$EXISTING_DRIVER" || "$EXISTING_DRIVER" == "sqlite" ]]; then
    set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "sqlite" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "${WORK_DIR}/data/aegisops.db" "$ENV_FILE"
  fi
  set_env_val "OPS_TLS_ENABLE" "true" "$ENV_FILE"
  set_env_val "OPS_LISTEN_ADDR" ":${LISTEN_PORT}" "$ENV_FILE"
  set_env_val "OPS_SSL_DIR" "${WORK_DIR}/deploy/ssl" "$ENV_FILE"
  set_env_val "OPS_DOWNLOADS_DIR" "${WORK_DIR}/downloads" "$ENV_FILE"
  set_env_val "OPS_UPGRADE_DIR" "${WORK_DIR}/data/upgrades" "$ENV_FILE"
  set_env_val "OPS_WEB_DIR" "${WORK_DIR}/web/dist" "$ENV_FILE"
  set_env_val "OPS_AGENT_SCRIPT_PATH" "${WORK_DIR}/deploy/scripts/install-agent.sh" "$ENV_FILE"
  set_env_val "OPS_BOOTSTRAP_OTP_FILE" "${WORK_DIR}/data/.bootstrap_login_otp" "$ENV_FILE"
  set_env_val "OPS_NGINX_VERIFY_ADDR" "127.0.0.1:${LISTEN_PORT}" "$ENV_FILE"
  if [[ "$LISTEN_PORT" == "443" ]] && ! port_in_use 80; then
    set_env_val "OPS_HTTP_REDIRECT_ADDR" ":80" "$ENV_FILE"
  else
    set_env_val "OPS_HTTP_REDIRECT_ADDR" "" "$ENV_FILE"
  fi
else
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
fi

EFFECTIVE_PUBLIC_URL="$(read_env_val "OPS_PUBLIC_URL" "$ENV_FILE")"
EFFECTIVE_PUBLIC_URL="${EFFECTIVE_PUBLIC_URL:-$RESOLVED_PUBLIC_URL}"
EFFECTIVE_DB_DRIVER="$(read_env_val "OPS_DB_DRIVER" "$ENV_FILE")"
EFFECTIVE_DB_MODE="$(read_env_val "OPS_DB_MODE" "$ENV_FILE")"
EFFECTIVE_DB_MODE="${EFFECTIVE_DB_MODE:-create}"
EFFECTIVE_ADMIN_USER="$(read_env_val "OPS_ADMIN_USER" "$ENV_FILE")"

EFFECTIVE_COMPOSE_PROFILE=""
if [[ "$INSTALL_MODE" == "docker" && "$EFFECTIVE_DB_MODE" == "create" ]]; then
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
  ok "prepare-only 模式完成：MODE=${INSTALL_MODE}, ENV=${ENV_FILE}, DB=${EFFECTIVE_DB_DRIVER}, DB_MODE=${EFFECTIVE_DB_MODE}, COMPOSE_PROFILE=${EFFECTIVE_COMPOSE_PROFILE:-none}, URL=${EFFECTIVE_PUBLIC_URL}, SELF_SIGNED=${CERT_IS_SELF_SIGNED}"
  exit 0
fi

# 6. 启动中心端服务
if [[ "$INSTALL_MODE" == "native" ]]; then
  # 生成安全加载 .env 的启动封装脚本（逐行导出，绝不 source，彻底避免特殊字符问题）
  cat > "${WORK_DIR}/bin/run-center.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
WORK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="${WORK_DIR}/deploy/.env"
if [[ -f "$ENV_FILE" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      export "${key}=${val}"
    fi
  done < "$ENV_FILE"
fi
exec "${WORK_DIR}/bin/aegisops-server"
EOF
  chmod 750 "${WORK_DIR}/bin/run-center.sh"

  if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
    info "正在注册并启动 systemd 服务 aegisops-center ..."
    cat > /etc/systemd/system/aegisops-center.service <<EOF
[Unit]
Description=AegisOps Center (Zero-Trust Server Monitoring & Security Dashboard)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${WORK_DIR}
ExecStart=${WORK_DIR}/bin/run-center.sh
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable aegisops-center >/dev/null 2>&1 || true
    systemctl restart aegisops-center
    ok "systemd 服务 aegisops-center 已启动"
  else
    warn "未检测到 systemd，已以后台守护方式启动中心端（日志: ${WORK_DIR}/data/center.log）。"
    nohup "${WORK_DIR}/bin/run-center.sh" > "${WORK_DIR}/data/center.log" 2>&1 &
  fi
else
  info "正在构建并启动 AegisOps 中心端容器（首次编译约需 1-2 分钟）..."
  if [[ -n "$EFFECTIVE_COMPOSE_PROFILE" ]]; then
    docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml --profile "$EFFECTIVE_COMPOSE_PROFILE" up -d --build
  else
    docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml up -d --build
  fi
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
  HEALTH_ARGS+=(--cacert "$CERT_PATH")
fi

info "正在执行中心端真实 API 健康检查 (${EFFECTIVE_PUBLIC_URL}/api/health -> 127.0.0.1:${HEALTH_PORT})..."
READY=0
for _ in $(seq 1 25); do
  if bash deploy/scripts/check-health.sh "${HEALTH_ARGS[@]}" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "$READY" -ne 1 ]]; then
  bash deploy/scripts/check-health.sh "${HEALTH_ARGS[@]}" || true
  if [[ "$INSTALL_MODE" == "native" ]]; then
    fatal "中心端健康检查未通过。请执行 journalctl -u aegisops-center -n 80 --no-pager 排查。"
  else
    fatal "中心端健康检查未通过。请执行 docker compose --env-file deploy/.env -f deploy/docker-compose.yml logs --tail=100 排查。"
  fi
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
echo "  运行模式         : ${INSTALL_MODE} ($( [[ "$INSTALL_MODE" == "native" ]] && echo '零依赖裸机 systemd + 原生 HTTPS' || echo 'Docker Compose' ))"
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
