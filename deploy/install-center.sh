#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端一键安装脚本（支持可视化选择 裸机 / Docker + 自动端口避让）
# 安全基线：
# 1. 交互式终端下自动弹出可视化部署模式菜单（支持 curl | sudo bash 读取 /dev/tty）；
#    - 裸机模式 (native)：静态 Go 单二进制 + systemd + 原生 HTTPS，不强制 Docker，~40MB 内存；
#    - 容器模式 (docker)：Docker Compose 编排，支持内置 MySQL / PostgreSQL；
# 2. 双模式均自动检测宿主机 80 / 443 端口占用，冲突时明确提示并自动切换空闲端口；
# 3. 严禁直接 source .env（防止 DSN 括号/&/空格引发 shell 注入或语法错误），严禁打印长期密钥；
# 4. 严格按实际 OPS_PUBLIC_URL 域名 + --resolve 绑定本地地址并校验可信证书与 API JSON。
# ==============================================================================

RELEASE_VERSION="${AEGIS_VERSION:-v0.1.1}"
REPO_SLUG="${AEGIS_REPO_SLUG:-futuresnail/aegisops}"
REPO_URL="${AEGIS_REPO_URL:-https://github.com/${REPO_SLUG}.git}"
INSTALL_MODE="${AEGIS_INSTALL_MODE:-}" # 留空时在交互终端自动弹窗让用户选 native 或 docker
MODE_EXPLICIT=0
[[ -n "$INSTALL_MODE" ]] && MODE_EXPLICIT=1

BUNDLE_URL="${AEGIS_BUNDLE_URL:-}"
BUNDLE_SHA256="${AEGIS_BUNDLE_SHA256:-}"
INSTALL_DIR="${AEGIS_INSTALL_DIR:-/opt/aegisops}"
DB_PROFILE="${AEGIS_DB_PROFILE:-}" # 留空默认 SQLite WAL；docker 模式可选 mysql 或 postgres
PUBLIC_URL_INPUT="${OPS_PUBLIC_URL:-}"
LISTEN_PORT_INPUT="${AEGIS_PORT:-}"
HTTP_PORT_INPUT="${AEGIS_HTTP_PORT:-}"
PREPARE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare-only) PREPARE_ONLY=1; shift ;;
    --mode) INSTALL_MODE="${2:-native}"; MODE_EXPLICIT=1; shift 2 ;;
    --docker) INSTALL_MODE="docker"; MODE_EXPLICIT=1; shift ;;
    --native) INSTALL_MODE="native"; MODE_EXPLICIT=1; shift ;;
    --version) RELEASE_VERSION="${2:-$RELEASE_VERSION}"; shift 2 ;;
    --port) LISTEN_PORT_INPUT="${2:-}"; shift 2 ;;
    --http-port) HTTP_PORT_INPUT="${2:-}"; shift 2 ;;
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
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"$port" -sTCP:LISTEN -nP >/dev/null 2>&1
  else
    return 1
  fi
}

port_owner_hint() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnpH 2>/dev/null | awk -v p=":${port}" '$4 ~ (p "$") {print $6; exit}' | sed 's/users:(("//;s/".*//'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"$port" -sTCP:LISTEN -nP 2>/dev/null | awk 'NR==2 {print $1; exit}'
  fi
}

pick_free_port() {
  local preferred="$1"
  shift
  if ! port_in_use "$preferred"; then
    echo "$preferred"
    return 0
  fi
  local p
  for p in "$@"; do
    if ! port_in_use "$p"; then
      echo "$p"
      return 0
    fi
  done
  for p in $(seq 18443 18543); do
    if ! port_in_use "$p"; then
      echo "$p"
      return 0
    fi
  done
  fatal "未能找到可用空闲端口（首选 ${preferred} 及备选端口均已被占用），请通过 --port 手动指定。"
}

sha256_file() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  fi
}

# 0. 可视化交互式安装向导（部署模式 + 数据库引擎；支持 curl | sudo bash 通过 /dev/tty 交互）
DB_MODE_INPUT=""
EXT_DB_DSN=""
if [[ "$PREPARE_ONLY" -eq 1 && "$MODE_EXPLICIT" -eq 0 ]]; then
  INSTALL_MODE="docker"
elif [[ "$MODE_EXPLICIT" -eq 0 ]]; then
  if [[ -r /dev/tty && -w /dev/tty ]]; then
    echo "" > /dev/tty
    echo "========================================================================" > /dev/tty
    printf "\033[1;36m  AegisOps 海滩云卫 · 中心端安装向导\033[0m\n" > /dev/tty
    echo "========================================================================" > /dev/tty
    echo "  [步骤 1/3] 请选择部署方式：" > /dev/tty
    echo "    1) 裸机极速安装 (推荐) — 零依赖单二进制 + systemd + 原生 HTTPS（不强制 Docker，内存 ~40MB）" > /dev/tty
    echo "    2) Docker Compose 部署 — 容器隔离编排（适合已有 Docker 或需要内置 MySQL/PostgreSQL）" > /dev/tty
    echo "========================================================================" > /dev/tty
    printf "  请输入编号 [1-2，直接回车默认 1]: " > /dev/tty
    MODE_CHOICE=""
    read -r MODE_CHOICE < /dev/tty || true
    case "${MODE_CHOICE:-1}" in
      2|docker|Docker|DOCKER) INSTALL_MODE="docker" ;;
      1|native|Native|NATIVE|"") INSTALL_MODE="native" ;;
      *) warn "未识别选项 '${MODE_CHOICE}'，默认使用裸机极速安装 (native)。"; INSTALL_MODE="native" ;;
    esac
    ok "已选择部署模式：${INSTALL_MODE}"
  else
    INSTALL_MODE="native"
  fi
fi

# 交互式选择数据库引擎（仅在未通过 --db-profile / AEGIS_DB_PROFILE 指定且为交互终端时弹出）
if [[ "$PREPARE_ONLY" -ne 1 && -z "$DB_PROFILE" && -r /dev/tty && -w /dev/tty ]]; then
  echo "" > /dev/tty
  echo "------------------------------------------------------------------------" > /dev/tty
  echo "  [步骤 2/3] 请选择数据库引擎：" > /dev/tty
  echo "    1) SQLite WAL (默认推荐，支持登录时手动切换) — 零配置单文件，免运维" > /dev/tty
  echo "    2) MySQL (5.7 / 8.0)    — 支持连接已有外部 MySQL 5.7+/8.0/MariaDB 或 Docker 内置新建" > /dev/tty
  echo "    3) PostgreSQL (12–16)   — 支持连接已有外部 PostgreSQL 或 Docker 内置新建" > /dev/tty
  echo "------------------------------------------------------------------------" > /dev/tty
  printf "  请输入编号 [1-3，直接回车默认 1]: " > /dev/tty
  DB_CHOICE=""
  read -r DB_CHOICE < /dev/tty || true
  case "${DB_CHOICE:-1}" in
    2|mysql|MySQL|MYSQL) DB_PROFILE="mysql" ;;
    3|postgres|pgsql|PostgreSQL|PG) DB_PROFILE="postgres" ;;
    1|sqlite|SQLite|"") DB_PROFILE="sqlite" ;;
    *) warn "未识别选项 '${DB_CHOICE}'，默认使用 SQLite WAL。"; DB_PROFILE="sqlite" ;;
  esac

  if [[ "$DB_PROFILE" == "mysql" || "$DB_PROFILE" == "postgres" ]]; then
    if [[ "$INSTALL_MODE" == "docker" ]]; then
      echo "  请选择 ${DB_PROFILE} 来源：" > /dev/tty
      echo "    1) Docker 自动新建内置 ${DB_PROFILE} 容器 (推荐)" > /dev/tty
      echo "    2) 连接已有外部 ${DB_PROFILE} 数据库" > /dev/tty
      printf "  请输入编号 [1-2，直接回车默认 1]: " > /dev/tty
      DB_SRC_CHOICE=""
      read -r DB_SRC_CHOICE < /dev/tty || true
      if [[ "${DB_SRC_CHOICE:-1}" == "2" ]]; then
        DB_MODE_INPUT="existing"
      else
        DB_MODE_INPUT="create"
      fi
    else
      info "裸机模式下将连接已有外部 ${DB_PROFILE} 数据库（如需自动拉起内置数据库容器，可选择 Docker 模式）。"
      DB_MODE_INPUT="existing"
    fi

    if [[ "$DB_MODE_INPUT" == "existing" ]]; then
      DEFAULT_DB_PORT="3306"
      [[ "$DB_PROFILE" == "postgres" ]] && DEFAULT_DB_PORT="5432"
      printf "  请输入 ${DB_PROFILE} 主机地址 [默认 127.0.0.1]: " > /dev/tty
      read -r EXT_HOST < /dev/tty || true
      EXT_HOST="${EXT_HOST:-127.0.0.1}"
      printf "  请输入端口 [默认 ${DEFAULT_DB_PORT}]: " > /dev/tty
      read -r EXT_PORT < /dev/tty || true
      EXT_PORT="${EXT_PORT:-$DEFAULT_DB_PORT}"
      printf "  请输入数据库名 [默认 ops_monitor]: " > /dev/tty
      read -r EXT_NAME < /dev/tty || true
      EXT_NAME="${EXT_NAME:-ops_monitor}"
      printf "  请输入用户名 [默认 ops_monitor]: " > /dev/tty
      read -r EXT_USER < /dev/tty || true
      EXT_USER="${EXT_USER:-ops_monitor}"
      printf "  请输入数据库密码 (输入时不回显): " > /dev/tty
      read -rs EXT_PASS < /dev/tty || true
      echo "" > /dev/tty
      if [[ "$DB_PROFILE" == "mysql" ]]; then
        EXT_DB_DSN="${EXT_USER}:${EXT_PASS}@tcp(${EXT_HOST}:${EXT_PORT})/${EXT_NAME}?charset=utf8mb4&parseTime=True&loc=Local"
      else
        EXT_DB_DSN="host=${EXT_HOST} user=${EXT_USER} password=${EXT_PASS} dbname=${EXT_NAME} port=${EXT_PORT} sslmode=disable TimeZone=Asia/Shanghai"
      fi
      ok "已配置外部 ${DB_PROFILE} 连接 (${EXT_HOST}:${EXT_PORT}/${EXT_NAME})"
    else
      ok "已选择 Docker 自动新建内置 ${DB_PROFILE} 容器"
    fi
  else
    DB_MODE_INPUT="create"
    ok "已选择数据库引擎：SQLite WAL"
  fi
fi

# 步骤 3/3：交互式询问是否将本机同时纳入监控（自动安装轻量 Agent，仅监控模式不动防火墙）
INSTALL_LOCAL_AGENT="${AEGIS_INSTALL_LOCAL_AGENT:-}"
if [[ "$PREPARE_ONLY" -ne 1 && -z "$INSTALL_LOCAL_AGENT" ]]; then
  if [[ -r /dev/tty && -w /dev/tty ]]; then
    echo "" > /dev/tty
    echo "------------------------------------------------------------------------" > /dev/tty
    echo "  [步骤 3/3] 是否同时将本机纳入监控？" > /dev/tty
    echo "    1) 是，安装完成后自动纳管本机 (推荐 — 轻量 Agent ~13MB，默认仅监控模式不动防火墙)" > /dev/tty
    echo "    2) 否，稍后在控制台手动添加其他服务器" > /dev/tty
    echo "------------------------------------------------------------------------" > /dev/tty
    printf "  请输入编号 [1-2，直接回车默认 1]: " > /dev/tty
    LOCAL_AGENT_CHOICE=""
    read -r LOCAL_AGENT_CHOICE < /dev/tty || true
    case "${LOCAL_AGENT_CHOICE:-1}" in
      2|n|N|no|NO) INSTALL_LOCAL_AGENT="no" ;;
      1|y|Y|yes|YES|"") INSTALL_LOCAL_AGENT="yes" ;;
      *) INSTALL_LOCAL_AGENT="yes" ;;
    esac
    if [[ "$INSTALL_LOCAL_AGENT" == "yes" ]]; then
      ok "已选择：中心端就绪后自动将本机纳入监控（仅监控模式）"
    else
      ok "已选择：暂不安装本机 Agent，稍后可在控制台手动添加"
    fi
  else
    INSTALL_LOCAL_AGENT="no"
  fi
fi

case "$INSTALL_MODE" in
  native|docker) ;;
  *) fatal "不支持的安装模式 --mode ${INSTALL_MODE}（可选 native 或 docker）。" ;;
esac

if [[ "$PREPARE_ONLY" -ne 1 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    warn "建议使用 root 或 sudo 运行此脚本（写入 /opt/aegisops、systemd 服务与监听端口需要权限）。"
  fi
  command -v curl >/dev/null 2>&1 || fatal "未检测到 curl，请先安装 curl。"
  command -v tar >/dev/null 2>&1 || fatal "未检测到 tar，请先安装 tar。"
fi

# 1. 环境准备：仅 docker 模式才检查或安装 Docker；native 模式完全不需要 Docker
if [[ "$PREPARE_ONLY" -ne 1 && "$INSTALL_MODE" == "docker" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    info "Docker 模式：未检测到 Docker，正在尝试自动安装..."
    curl -fsSL https://get.docker.com | sh || fatal "Docker 自动安装失败（OpenCloudOS/CentOS 可先执行 dnf install -y docker docker-compose-plugin，或改选裸机模式 --native）。"
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi
  if ! docker compose version >/dev/null 2>&1; then
    fatal "未检测到 docker compose 插件，请安装 docker-compose-plugin 或改选裸机模式 --native。"
  fi
  ok "Docker 与 Docker Compose 环境就绪"
fi

# 2. 获取程序包（native 模式优先直接下载预编译单二进制包；docker 模式拉源码或源码包）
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
    if ! curl -fsSL "$BUNDLE_URL" -o "$TMP_BUNDLE"; then
      rm -f "$TMP_BUNDLE"
      fatal "未能下载裸机预编译包: ${BUNDLE_URL}（如尚未发布线上 Release，请通过 --bundle-url 指定本地包地址，或改选 Docker 模式 --docker 从源码构建）。"
    fi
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
        if command -v git >/dev/null 2>&1; then
          info "正在拉取项目源码至 ${WORK_DIR} ..."
          git clone --depth=1 "$REPO_URL" "$WORK_DIR"
        else
          ARCHIVE_URL="https://github.com/${REPO_SLUG}/archive/refs/heads/main.tar.gz"
          info "未检测到 git，自动改用源码压缩包直接下载至 ${WORK_DIR} (${ARCHIVE_URL}) ..."
          mkdir -p -m 750 "$WORK_DIR"
          TMP_ARCHIVE="$(mktemp /tmp/aegisops-src.XXXXXX.tar.gz)"
          curl -fsSL "$ARCHIVE_URL" -o "$TMP_ARCHIVE" || {
            rm -f "$TMP_ARCHIVE"
            fatal "下载源码压缩包失败: ${ARCHIVE_URL}"
          }
          tar --no-same-owner --strip-components=1 -xzf "$TMP_ARCHIVE" -C "$WORK_DIR"
          rm -f "$TMP_ARCHIVE"
          ok "源码压缩包已解压至 ${WORK_DIR}（无需 git）"
        fi
      fi
    fi
  fi
fi

cd "$WORK_DIR"

# 3. 端口占用自动检测与避让（裸机 & Docker 双模式均生效）
HTTPS_PORT="${LISTEN_PORT_INPUT:-443}"
HTTP_PORT="${HTTP_PORT_INPUT:-80}"
PORT_AUTO_SWITCHED=0

if [[ -n "$PUBLIC_URL_INPUT" ]]; then
  RESOLVED_PUBLIC_URL="${PUBLIC_URL_INPUT%/}"
  URL_STRIP="${RESOLVED_PUBLIC_URL#https://}"
  URL_STRIP="${URL_STRIP#http://}"
  HP="${URL_STRIP%%/*}"
  if [[ "$HP" == *:* ]]; then
    HTTPS_PORT="${HP##*:}"
  fi
fi

if [[ "$PREPARE_ONLY" -ne 1 ]]; then
  # 检测 HTTPS 端口是否被其他服务占用
  SELF_OWNED_HTTPS=0
  if [[ "$INSTALL_MODE" == "native" ]] && systemctl is-active --quiet aegisops-center 2>/dev/null; then
    SELF_OWNED_HTTPS=1
  elif [[ "$INSTALL_MODE" == "docker" ]] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'ops-web'; then
    SELF_OWNED_HTTPS=1
  fi

  if [[ "$SELF_OWNED_HTTPS" -eq 0 ]] && port_in_use "$HTTPS_PORT"; then
    OWNER="$(port_owner_hint "$HTTPS_PORT")"
    NEW_HTTPS_PORT="$(pick_free_port "$HTTPS_PORT" 8443 9443 10443 18443 28443 38443)"
    warn "检测到宿主机 HTTPS 端口 ${HTTPS_PORT} 已被占用${OWNER:+ (进程: ${OWNER})}，已自动切换 HTTPS 端口为 ${NEW_HTTPS_PORT}！"
    HTTPS_PORT="$NEW_HTTPS_PORT"
    PORT_AUTO_SWITCHED=1
  fi

  # 检测 HTTP 80 端口是否被其他服务占用
  if [[ "$SELF_OWNED_HTTPS" -eq 0 ]] && port_in_use "$HTTP_PORT"; then
    OWNER80="$(port_owner_hint "$HTTP_PORT")"
    if [[ "$INSTALL_MODE" == "docker" ]]; then
      NEW_HTTP_PORT="$(pick_free_port "$HTTP_PORT" 8080 8880 18080 28080 38080)"
      warn "检测到宿主机 HTTP 端口 ${HTTP_PORT} 已被占用${OWNER80:+ (进程: ${OWNER80})}，已自动切换容器 HTTP 端口为 ${NEW_HTTP_PORT}！"
      HTTP_PORT="$NEW_HTTP_PORT"
    else
      warn "检测到宿主机 HTTP 端口 ${HTTP_PORT} 已被占用${OWNER80:+ (进程: ${OWNER80})}，裸机模式将自动跳过 80 跳转监听，仅监听 HTTPS 端口 ${HTTPS_PORT}。"
      HTTP_PORT=""
    fi
  fi
fi

# 构造最终对外 HTTPS 访问地址（确保与实际监听端口完全一致）
if [[ -n "$PUBLIC_URL_INPUT" ]]; then
  if [[ "$PORT_AUTO_SWITCHED" -eq 1 ]]; then
    URL_SCHEME="${RESOLVED_PUBLIC_URL%%://*}"
    URL_REST="${RESOLVED_PUBLIC_URL#*://}"
    URL_HOST="${URL_REST%%/*}"
    URL_HOST="${URL_HOST%%:*}"
    RESOLVED_PUBLIC_URL="${URL_SCHEME}://${URL_HOST}:${HTTPS_PORT}"
  fi
else
  PUBLIC_IP=""
  if [[ "$PREPARE_ONLY" -ne 1 ]]; then
    PUBLIC_IP="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || true)"
  fi
  LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  ACCESS_HOST="${PUBLIC_IP:-$LOCAL_IP}"
  if [[ "$HTTPS_PORT" == "443" ]]; then
    RESOLVED_PUBLIC_URL="https://${ACCESS_HOST}"
  else
    RESOLVED_PUBLIC_URL="https://${ACCESS_HOST}:${HTTPS_PORT}"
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
if [[ -n "$PUBLIC_URL_INPUT" || "$PORT_AUTO_SWITCHED" -eq 1 || -z "$(read_env_val "OPS_PUBLIC_URL" "$ENV_FILE")" ]]; then
  set_env_val "OPS_PUBLIC_URL" "$RESOLVED_PUBLIC_URL" "$ENV_FILE"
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
  if [[ "$DB_MODE_INPUT" == "existing" && -n "$EXT_DB_DSN" ]]; then
    set_env_val "OPS_DB_MODE" "existing" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "$DB_PROFILE" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "$EXT_DB_DSN" "$ENV_FILE"
  else
    EXISTING_DRIVER="$(read_env_val "OPS_DB_DRIVER" "$ENV_FILE")"
    if [[ -z "$EXISTING_DRIVER" || "$EXISTING_DRIVER" == "sqlite" || "$DB_PROFILE" == "sqlite" ]]; then
      set_env_val "OPS_DB_MODE" "create" "$ENV_FILE"
      set_env_val "OPS_DB_DRIVER" "sqlite" "$ENV_FILE"
      set_env_val "OPS_DB_DSN" "${WORK_DIR}/data/aegisops.db" "$ENV_FILE"
    fi
  fi
  set_env_val "OPS_TLS_ENABLE" "true" "$ENV_FILE"
  set_env_val "OPS_LISTEN_ADDR" ":${HTTPS_PORT}" "$ENV_FILE"
  set_env_val "OPS_SSL_DIR" "${WORK_DIR}/deploy/ssl" "$ENV_FILE"
  set_env_val "OPS_DOWNLOADS_DIR" "${WORK_DIR}/downloads" "$ENV_FILE"
  set_env_val "OPS_UPGRADE_DIR" "${WORK_DIR}/data/upgrades" "$ENV_FILE"
  set_env_val "OPS_WEB_DIR" "${WORK_DIR}/web/dist" "$ENV_FILE"
  set_env_val "OPS_AGENT_SCRIPT_PATH" "${WORK_DIR}/deploy/scripts/install-agent.sh" "$ENV_FILE"
  set_env_val "OPS_BOOTSTRAP_OTP_FILE" "${WORK_DIR}/data/.bootstrap_login_otp" "$ENV_FILE"
  set_env_val "OPS_NGINX_VERIFY_ADDR" "127.0.0.1:${HTTPS_PORT}" "$ENV_FILE"
  if [[ "$HTTPS_PORT" == "443" && -n "$HTTP_PORT" ]]; then
    set_env_val "OPS_HTTP_REDIRECT_ADDR" ":${HTTP_PORT}" "$ENV_FILE"
  else
    set_env_val "OPS_HTTP_REDIRECT_ADDR" "" "$ENV_FILE"
  fi
else
  set_env_val "OPS_HTTP_PORT" "${HTTP_PORT:-80}" "$ENV_FILE"
  set_env_val "OPS_HTTPS_PORT" "${HTTPS_PORT:-443}" "$ENV_FILE"
  if [[ "$DB_MODE_INPUT" == "existing" && -n "$EXT_DB_DSN" ]]; then
    set_env_val "OPS_DB_MODE" "existing" "$ENV_FILE"
    set_env_val "OPS_DB_DRIVER" "$DB_PROFILE" "$ENV_FILE"
    set_env_val "OPS_DB_DSN" "$EXT_DB_DSN" "$ENV_FILE"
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
  info "正在启动 AegisOps 中心端容器（HTTP=${HTTP_PORT:-80}, HTTPS=${HTTPS_PORT:-443}）..."
  COMPOSE_BASE=(docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml)
  if [[ -n "$EFFECTIVE_COMPOSE_PROFILE" ]]; then
    COMPOSE_BASE+=(--profile "$EFFECTIVE_COMPOSE_PROFILE")
  fi

  # 强烈推荐零编译模式：优先直接拉取官方预构建多架构镜像（5秒完成、不占编译内存，2G 小内存机器绝不卡死）
  if [[ "${AEGISOPS_BUILD_FROM_SOURCE:-0}" != "1" ]]; then
    info "优先采用「零编译预构建镜像」模式拉取镜像（如需源码编译可设置 AEGISOPS_BUILD_FROM_SOURCE=1）..."
    if "${COMPOSE_BASE[@]}" pull server web; then
      ok "预构建镜像拉取成功（零编译模式）"
      "${COMPOSE_BASE[@]}" up -d --no-build
    else
      warn "预构建镜像拉取失败，将自动降级为「低内存串行源码构建」（先 server 后 web，避免并发 OOM）..."
      "${COMPOSE_BASE[@]}" build server
      "${COMPOSE_BASE[@]}" build web
      "${COMPOSE_BASE[@]}" up -d --no-build
    fi
  else
    info "已开启源码构建模式：采用低内存串行构建（先 server 后 web）..."
    "${COMPOSE_BASE[@]}" build server
    "${COMPOSE_BASE[@]}" build web
    "${COMPOSE_BASE[@]}" up -d --no-build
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
  cp "${WORK_DIR}/deploy/scripts/aegisops-cli.sh" /usr/local/bin/aops
  chmod 755 /usr/local/bin/aops
  ln -sf /usr/local/bin/aops /usr/local/bin/aegisops
fi

LOCAL_AGENT_STATUS="未安装（可随时在控制台「服务器节点 -> 纳管新服务器」添加）"
if [[ "${INSTALL_LOCAL_AGENT:-no}" == "yes" ]]; then
  info "正在将中心端本机自动纳入监控（仅监控模式，不修改本机防火墙）..."
  LOCAL_HN="$(hostname 2>/dev/null || echo 'center-host')"
  LOCAL_PRIV_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  LOCAL_PUB_IP="$(curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || echo "${LOCAL_PRIV_IP:-127.0.0.1}")"
  REG_OUT=""
  if [[ "$INSTALL_MODE" == "native" ]]; then
    REG_OUT="$(set -a; source "$ENV_FILE"; set +a; "${WORK_DIR}/bin/aegisops-server" --bootstrap-local-node --local-hostname "$LOCAL_HN" --local-public-ip "$LOCAL_PUB_IP" --local-private-ip "$LOCAL_PRIV_IP" 2>/dev/null || true)"
  else
    REG_OUT="$(docker compose --env-file "$ENV_FILE" -f "${WORK_DIR}/deploy/docker-compose.yml" exec -T server /app/ops-server --bootstrap-local-node --local-hostname "$LOCAL_HN" --local-public-ip "$LOCAL_PUB_IP" --local-private-ip "$LOCAL_PRIV_IP" 2>/dev/null || true)"
  fi
  LOCAL_REG_TOKEN="$(printf "%s\n" "$REG_OUT" | awk -F= '/^AEGIS_LOCAL_REG_TOKEN=/{print $2; exit}')"
  if [[ -n "$LOCAL_REG_TOKEN" && -f "${WORK_DIR}/deploy/scripts/install-agent.sh" ]]; then
    AGENT_ARGS=(--server "$EFFECTIVE_PUBLIC_URL" --register-token "$LOCAL_REG_TOKEN")
    if [[ "$EFFECTIVE_PUBLIC_URL" == https://* && "$CERT_IS_SELF_SIGNED" -eq 1 && -f "$CERT_PATH" ]]; then
      AGENT_ARGS+=(--ca-cert "$CERT_PATH")
    fi
    if bash "${WORK_DIR}/deploy/scripts/install-agent.sh" "${AGENT_ARGS[@]}"; then
      ok "本机 Agent 已安装并接入监控（主机名: ${LOCAL_HN}，仅监控模式）"
      LOCAL_AGENT_STATUS="已自动纳管本机 (${LOCAL_HN}，仅监控模式)"
    else
      warn "本机 Agent 自动安装未成功，不影响中心端使用；您可登录后在「服务器节点」手动添加。"
      LOCAL_AGENT_STATUS="自动安装失败（可在控制台手动添加）"
    fi
  else
    warn "未能签发本机一次性注册凭据，跳过本机 Agent 自动安装。"
    LOCAL_AGENT_STATUS="已跳过（可在控制台手动添加）"
  fi
fi

EFFECTIVE_ADMIN_PASS="$(read_env_val "OPS_ADMIN_PASS" "$ENV_FILE")"

echo ""
echo "========================================================================"
printf "\033[1;32m  AegisOps 海滩云卫 · 中心端安装并健康校验通过！\033[0m\n"
echo "========================================================================"
echo "  运行模式         : ${INSTALL_MODE} ($( [[ "$INSTALL_MODE" == "native" ]] && echo '零依赖裸机 systemd + 原生 HTTPS' || echo 'Docker Compose' ))"
echo "  访问地址 (HTTPS) : ${EFFECTIVE_PUBLIC_URL}"
if [[ "$PORT_AUTO_SWITCHED" -eq 1 ]]; then
  echo "  端口自动避让提示 : 原 443 端口已被占用，已自动切换至 ${HTTPS_PORT}（请确保云防火墙/安全组放行 TCP ${HTTPS_PORT}）"
fi
echo "  随机管理员账号   : ${EFFECTIVE_ADMIN_USER}"
echo "  随机管理员密码   : ${EFFECTIVE_ADMIN_PASS}"
if [[ "${EFFECTIVE_DB_DRIVER:-sqlite}" == "sqlite" ]]; then
  echo "  数据库引擎       : sqlite（支持登录时手动切换 MySQL / PostgreSQL）"
else
  echo "  数据库引擎       : ${EFFECTIVE_DB_DRIVER}（${EFFECTIVE_DB_MODE}）"
fi
echo "  密钥配置文件     : ${ENV_FILE} (权限 600，请妥善保存)"
if [[ "$CERT_IS_SELF_SIGNED" -eq 1 ]]; then
  echo "  TLS 证书状态     : 自签引导证书（首次登录后可在「系统设置 -> SSL 证书管理」切换正式证书）"
else
  echo "  TLS 证书状态     : 已加载 CA 签发证书 (deploy/ssl/server.crt)"
fi
echo "  本机监控 Agent   : ${LOCAL_AGENT_STATUS}"
echo "------------------------------------------------------------------------"
echo "  快捷管理菜单     : aops               （查看入口/状态/日志/重启/应急恢复）"
echo "  首登 6 位引导码  : aops otp           （登录页触发发送后执行）"
echo "  重查账号与密码   : aops pass          （同时兼容旧命令 aegisops）"
echo "------------------------------------------------------------------------"
echo "  下一步建议："
echo "  1. 通过 HTTPS 打开控制台，使用上方随机账号密码与 aops otp 引导码完成登录；"
echo "  2. 进入「系统设置」绑定 TOTP 2FA、配置 SMTP 邮箱或短信网关并按需修改初始密码；"
echo "  3. 进入「服务器节点 -> 添加节点」生成短期一次性注册命令，纳管受控 Linux 主机。"
echo "========================================================================"
