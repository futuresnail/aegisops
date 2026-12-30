#!/usr/bin/env bash
# 单机首装验收。仅本机检查，不执行下载的程序，不改配置、不请求登录。
set -euo pipefail
cd "$(dirname "$0")/../.."
fail() { echo "[失败] $*" >&2; exit 1; }
trap 'echo "[失败] 第 $LINENO 行，请检查上一步输出" >&2' ERR
[[ -s deploy/.env ]] || fail "缺少 deploy/.env，请先安装中心端"
for f in deploy/.env deploy/ssl/server.key; do
  [[ -s "$f" && "$(stat -c %a "$f")" == 600 ]] || fail "$f 应存在且权限为 600"
done
url=$(sed -n 's/^OPS_PUBLIC_URL=//p' deploy/.env)
[[ "$url" =~ ^https://[a-zA-Z0-9.-]+$ ]] || fail "仅支持默认 443 端口的 HTTPS 域名或 IPv4"
trusted_proxies=$(sed -n 's/^OPS_TRUSTED_PROXIES=//p' deploy/.env)
[[ -n "$trusted_proxies" ]] || fail "deploy/.env 缺少 OPS_TRUSTED_PROXIES 显式可信代理白名单"
host=${url#https://}
dc=(docker compose --env-file deploy/.env -f deploy/docker-compose.yml)
"${dc[@]}" config -q
running=$("${dc[@]}" ps --status running --services)
for svc in server web; do
  grep -Fxq "$svc" <<<"$running" || fail "$svc 未运行"
done
"${dc[@]}" exec -T web nginx -t
echo '[通过] 配置、文件权限、容器及 Nginx'
export NO_PROXY='*' no_proxy='*'
opts=(--resolve "$host:443:127.0.0.1")
case "${1:-}" in
  --public-ca) ;;
  '') opts+=(--cacert deploy/ssl/server.crt) ;;
  *) fail "用法：bash deploy/scripts/verify-trial.sh [--public-ca]" ;;
esac
bash deploy/scripts/check-health.sh --url "$url/api/health" "${opts[@]}"
request() { curl -sS --connect-timeout 4 --max-time 45 "${opts[@]}" "$@"; }
for endpoint in /deploy/.env /downloads/nonexistent-trial-file; do
  code=$(request -o /dev/null -w '%{http_code}' "$url$endpoint")
  [[ "$code" == 404 ]] || fail "$endpoint 返回 $code，预期 404"
done
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
request -f "$url/deploy/install-agent.sh" -o "$tmp/installer"
cmp -s "$tmp/installer" deploy/scripts/install-agent.sh || fail "安装脚本与本地版本不一致"
for arch in amd64 arm64; do
  name=ops-agent-linux-$arch
  request -f "$url/downloads/$name" -o "$tmp/$name"
  request -f "$url/downloads/$name.sha256" -o "$tmp/$name.sha256"
  [[ "$(od -An -tx1 -N4 "$tmp/$name" | tr -d ' \n')" == 7f454c46 ]] || fail "$name 不是 ELF"
  expected=$(awk 'NR==1{print $1}' "$tmp/$name.sha256")
  actual=$(sha256sum "$tmp/$name" | awk '{print $1}')
  [[ "$actual" == "$expected" ]] || fail "$name 摘要不符"
  echo "[通过] $name 文件头及 SHA-256"
done
echo '[通过] 本机入口、敏感路径隔离及下载。外部网络、登录和节点上报请按手册单独验收。'
