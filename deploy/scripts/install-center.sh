#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo "  AegisOps (海滩云卫) 中心端安装与数据库配置向导"
echo "============================================================"

echo ""
echo "第一步：请选择数据库部署方式"
echo "  [1] 使用已有数据库（自由接入现有 MySQL / PostgreSQL / SQLite）"
echo "  [2] 新建数据库（自动初始化或通过 Docker Compose 拉起新库）"
read -rp "请输入选项 [1/2] (默认 1): " DB_MODE_CHOICE
DB_MODE_CHOICE=${DB_MODE_CHOICE:-1}
if [[ "$DB_MODE_CHOICE" == "2" ]]; then
  OPS_DB_MODE="create"
else
  OPS_DB_MODE="existing"
fi

echo ""
echo "第二步：请选择数据库类型"
echo "  [1] SQLite（单文件零运维，适合中小规模快速部署）"
echo "  [2] PostgreSQL 16（高并发推荐）"
echo "  [3] MySQL 8.0（通用生产推荐）"
read -rp "请输入选项 [1/2/3] (默认 1): " DB_TYPE_CHOICE
DB_TYPE_CHOICE=${DB_TYPE_CHOICE:-1}

case "$DB_TYPE_CHOICE" in
  1)
    OPS_DB_DRIVER="sqlite"
    read -rp "SQLite 数据文件路径 (默认 ./data/aegisops.db): " SQLITE_PATH
    SQLITE_PATH=${SQLITE_PATH:-./data/aegisops.db}
    OPS_DB_DSN="${SQLITE_PATH}?_journal_mode=WAL&_busy_timeout=5000"
    ;;
  2)
    OPS_DB_DRIVER="postgres"
    read -rp "PostgreSQL 主机 (默认 127.0.0.1): " PG_HOST; PG_HOST=${PG_HOST:-127.0.0.1}
    read -rp "PostgreSQL 端口 (默认 5432): " PG_PORT; PG_PORT=${PG_PORT:-5432}
    read -rp "数据库名 (默认 ops_monitor): " PG_DB; PG_DB=${PG_DB:-ops_monitor}
    read -rp "用户名 (默认 ops_monitor): " PG_USER; PG_USER=${PG_USER:-ops_monitor}
    read -rsp "密码: " PG_PASS; echo ""
    OPS_DB_DSN="host=${PG_HOST} user=${PG_USER} password=${PG_PASS} dbname=${PG_DB} port=${PG_PORT} sslmode=disable TimeZone=Asia/Shanghai"
    ;;
  3)
    OPS_DB_DRIVER="mysql"
    read -rp "MySQL 主机 (默认 127.0.0.1): " MY_HOST; MY_HOST=${MY_HOST:-127.0.0.1}
    read -rp "MySQL 端口 (默认 3306): " MY_PORT; MY_PORT=${MY_PORT:-3306}
    read -rp "数据库名 (默认 ops_monitor): " MY_DB; MY_DB=${MY_DB:-ops_monitor}
    read -rp "用户名 (默认 ops_monitor): " MY_USER; MY_USER=${MY_USER:-ops_monitor}
    read -rsp "密码: " MY_PASS; echo ""
    OPS_DB_DSN="${MY_USER}:${MY_PASS}@tcp(${MY_HOST}:${MY_PORT})/${MY_DB}?charset=utf8mb4&parseTime=True&loc=Local"
    ;;
  *)
    echo "无效选项" && exit 1
    ;;
esac

JWT_RAND=$(openssl rand -hex 24 2>/dev/null || echo "replace-with-random-32-byte-jwt-secret")
AES_RAND=$(openssl rand -hex 16 2>/dev/null || echo "replace-with-random-32-byte-aes-key")

cat > deploy/.env <<EOF
OPS_DB_MODE=${OPS_DB_MODE}
OPS_DB_DRIVER=${OPS_DB_DRIVER}
OPS_DB_DSN=${OPS_DB_DSN}
OPS_JWT_SECRET=${JWT_RAND}
OPS_ENCRYPT_KEY=${AES_RAND}
OPS_PUBLIC_URL=https://ops.yourdomain.com
EOF

echo ""
echo "[OK] 已生成 deploy/.env（模式: ${OPS_DB_MODE}，数据库: ${OPS_DB_DRIVER}）"
echo "接下来可执行: cd deploy && docker compose up -d --build"
