#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 随机密钥与环境配置初始化脚本
# 安全原则：生成的密码与长期密钥仅写入权限为 600 的 deploy/.env，绝不打印到标准输出或日志。
# ==============================================================================

ENV_FILE="$(dirname "$0")/.env"
FORCE=0
PUBLIC_URL="${OPS_PUBLIC_URL:-https://127.0.0.1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --public-url) PUBLIC_URL="${2:-https://127.0.0.1}"; shift 2 ;;
    --env-file) ENV_FILE="${2:-$ENV_FILE}"; shift 2 ;;
    *) shift ;;
  esac
done

PUBLIC_URL="${PUBLIC_URL%/}"

if [[ -f "$ENV_FILE" && "$FORCE" -ne 1 ]]; then
  echo "已存在 ${ENV_FILE}，为避免覆盖现有密钥已跳过。如需重新生成请执行：bash deploy/init-secrets.sh --force"
  exit 0
fi

gen_hex() {
  openssl rand -hex "$1"
}

gen_pass() {
  openssl rand -base64 24 | tr -dc 'A-Za-z0-9@#%^&*' | head -c 20
}

gen_admin_user() {
  printf "ops_%s" "$(openssl rand -hex 4)"
}

JWT_SECRET="$(gen_hex 24)"
ENCRYPT_KEY="$(gen_hex 16)"
NGINX_RELOAD_TOKEN="$(gen_hex 24)"
ADMIN_USER="${OPS_ADMIN_USER:-$(gen_admin_user)}"
ADMIN_PASS="$(gen_pass)"
MYSQL_ROOT_PASS="$(gen_pass)"
MYSQL_APP_PASS="$(gen_pass)"
PG_APP_PASS="$(gen_pass)"

umask 077
cat > "$ENV_FILE" <<EOF
# 由 deploy/init-secrets.sh 自动生成（所有密码与密钥均为随机强口令，权限 600）
OPS_DB_MODE=create
OPS_DB_DRIVER=sqlite
OPS_DB_DSN=/data/aegisops.db

# 如切换 MySQL 8.0（启动加 --profile mysql）：
# OPS_DB_DRIVER=mysql
# OPS_DB_DSN=ops_monitor:${MYSQL_APP_PASS}@tcp(mysql:3306)/ops_monitor?charset=utf8mb4&parseTime=True&loc=Local
MYSQL_ROOT_PASSWORD=${MYSQL_ROOT_PASS}
MYSQL_DATABASE=ops_monitor
MYSQL_USER=ops_monitor
MYSQL_PASSWORD=${MYSQL_APP_PASS}

# 如切换 PostgreSQL 16（启动加 --profile postgres）：
# OPS_DB_DRIVER=postgres
# OPS_DB_DSN=host=postgres user=ops_monitor password=${PG_APP_PASS} dbname=ops_monitor port=5432 sslmode=disable TimeZone=Asia/Shanghai
PG_DATABASE=ops_monitor
PG_USER=ops_monitor
PG_PASSWORD=${PG_APP_PASS}

OPS_PUBLIC_URL=${PUBLIC_URL}
OPS_TRUSTED_PROXIES=127.0.0.1,::1,172.30.240.10
OPS_JWT_SECRET=${JWT_SECRET}
OPS_ENCRYPT_KEY=${ENCRYPT_KEY}
OPS_NGINX_RELOAD_TOKEN=${NGINX_RELOAD_TOKEN}
OPS_ADMIN_USER=${ADMIN_USER}
OPS_ADMIN_PASS=${ADMIN_PASS}
OPS_ADMIN_PHONE=13800138000
OPS_ADMIN_EMAIL=admin@company.com
EOF

chmod 600 "$ENV_FILE"
echo "============================================================"
echo "已生成随机密钥配置文件: ${ENV_FILE} (权限 600)"
echo "随机初始管理员账号: ${ADMIN_USER}"
echo "出于安全考虑，密码与长期密钥未打印到终端或日志。"
echo "请在受控终端按需查看初始密码: grep '^OPS_ADMIN_PASS=' ${ENV_FILE}"
echo "上线前请检查 OPS_PUBLIC_URL、OPS_ADMIN_PHONE 与 OPS_ADMIN_EMAIL，并在首次登录后修改密码与绑定 2FA。"
echo "============================================================"
