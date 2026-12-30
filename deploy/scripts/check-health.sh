#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# AegisOps 海滩云卫 · 中心端真实健康检查脚本
# 严格校验 HTTP 200 状态码、application/json 响应头与 {"status":"ok"} 载荷；
# 支持 --resolve <host:port:127.0.0.1> 与 --cacert <cert> 验证真实域名与证书；
# 明确拒绝 301/302 重定向、HTML 页面、超时与后端未就绪，失败返回非零并输出排查提示。
# ==============================================================================

URL=""
TIMEOUT=5
INSECURE=0
RESOLVE_ENTRY=""
CACERT_PATH=""

usage() {
  cat <<'EOF'
Usage:
  bash deploy/scripts/check-health.sh --url https://ops.example.com/api/health [--resolve ops.example.com:443:127.0.0.1] [--cacert deploy/ssl/server.crt] [--timeout 5]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) URL="${2:-}"; shift 2 ;;
    --timeout) TIMEOUT="${2:-5}"; shift 2 ;;
    --resolve) RESOLVE_ENTRY="${2:-}"; shift 2 ;;
    --cacert) CACERT_PATH="${2:-}"; shift 2 ;;
    --insecure) INSECURE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$URL" ]]; then
  usage >&2
  exit 1
fi

TMP_BODY="$(mktemp)"
cleanup() { rm -f "$TMP_BODY"; }
trap cleanup EXIT

CURL_ARGS=(
  -sS
  --connect-timeout "$TIMEOUT"
  --max-time "$TIMEOUT"
  -o "$TMP_BODY"
  -w "%{http_code}\n%{content_type}"
)
if [[ -n "$RESOLVE_ENTRY" ]]; then
  CURL_ARGS+=(--resolve "$RESOLVE_ENTRY")
fi
if [[ -n "$CACERT_PATH" ]]; then
  CURL_ARGS+=(--cacert "$CACERT_PATH")
elif [[ "$INSECURE" -eq 1 ]]; then
  CURL_ARGS+=(-k)
fi

META=""
if ! META="$(curl "${CURL_ARGS[@]}" "$URL" 2>&1)"; then
  echo "[HEALTH FAIL] 请求失败、证书校验不通过或超时 (${URL}): ${META}" >&2
  echo "排查建议: 检查容器状态 (docker compose -f deploy/docker-compose.yml ps)、证书域名 SAN 以及防火墙/端口映射。" >&2
  exit 1
fi

HTTP_CODE="$(printf "%s" "$META" | sed -n '1p' | tr -d '\r')"
CONTENT_TYPE="$(printf "%s" "$META" | sed -n '2p' | tr -d '\r')"

if [[ "$HTTP_CODE" == "301" || "$HTTP_CODE" == "302" || "$HTTP_CODE" == "307" || "$HTTP_CODE" == "308" ]]; then
  echo "[HEALTH FAIL] 收到 HTTP ${HTTP_CODE} 重定向 (${URL})，拒绝将其视为健康。" >&2
  echo "排查建议: 请使用 HTTPS 入口地址，避免使用会 301 跳转的 HTTP 80 地址。" >&2
  exit 1
fi

if [[ "$HTTP_CODE" != "200" ]]; then
  echo "[HEALTH FAIL] 预期 HTTP 200，实际返回 HTTP ${HTTP_CODE} (${URL})。" >&2
  echo "排查建议: 后端可能仍在初始化或数据库启动失败，请执行 docker compose -f deploy/docker-compose.yml logs --tail=80 server。" >&2
  exit 1
fi

LOWER_CT="$(printf "%s" "$CONTENT_TYPE" | tr '[:upper:]' '[:lower:]')"
if [[ "$LOWER_CT" != *"application/json"* ]]; then
  echo "[HEALTH FAIL] 响应 Content-Type 非 JSON (${CONTENT_TYPE:-empty})，可能命中了前端 HTML 回退。" >&2
  echo "排查建议: 检查 Nginx location /api/ 反代配置，确认请求已转发至 Go 后端 server:8080。" >&2
  exit 1
fi

if grep -qiE '<(!doctype|html|head|body)' "$TMP_BODY"; then
  echo "[HEALTH FAIL] 响应正文包含 HTML 标签，拒绝误判为 API 健康。" >&2
  echo "排查建议: 检查 Nginx /api/ 路由是否被 SPA try_files 拦截。" >&2
  exit 1
fi

JSON_OK=0
if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1],"r",encoding="utf-8")); assert isinstance(d,dict) and d.get("status")=="ok"' "$TMP_BODY" 2>/dev/null; then
    JSON_OK=1
  fi
elif command -v node >/dev/null 2>&1; then
  if node -e 'const fs=require("fs"); const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); if(!d || d.status!=="ok") process.exit(1);' "$TMP_BODY" 2>/dev/null; then
    JSON_OK=1
  fi
else
  if grep -qE '"status"[[:space:]]*:[[:space:]]*"ok"' "$TMP_BODY"; then
    JSON_OK=1
  fi
fi

if [[ "$JSON_OK" -ne 1 ]]; then
  echo "[HEALTH FAIL] JSON 校验未通过，未找到预期字段 {\"status\":\"ok\"} (${URL})。" >&2
  echo "排查建议: 核查后端健康检查接口 /api/health 返回结构与日志。" >&2
  exit 1
fi

echo "[HEALTH OK] ${URL} -> HTTP 200 (application/json, status=ok)"
exit 0
