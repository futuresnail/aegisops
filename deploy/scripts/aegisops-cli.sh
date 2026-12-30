#!/usr/bin/env bash
set -euo pipefail

# AegisOps 海滩云卫 · 宝塔风格快捷管理命令 (/usr/local/bin/aegisops)
WORK_DIR="${AEGIS_INSTALL_DIR:-/opt/aegisops}"
ENV_FILE="${WORK_DIR}/deploy/.env"
COMPOSE_FILE="${WORK_DIR}/deploy/docker-compose.yml"

read_env() {
  local key="$1"
  [[ -f "$ENV_FILE" ]] || return 0
  awk -v k="$key" '/^[[:space:]]*#/ || /^[[:space:]]*$/ { next } { pos=index($0,"="); if (pos>0 && substr($0,1,pos-1)==k) { print substr($0,pos+1); exit } }' "$ENV_FILE"
}

dc() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

show_info() {
  local url usr pass db
  url="$(read_env OPS_PUBLIC_URL)"
  usr="$(read_env OPS_ADMIN_USER)"
  pass="$(read_env OPS_ADMIN_PASS)"
  db="$(read_env OPS_DB_DRIVER)"
  echo "============================================================"
  echo "  AegisOps 海滩云卫 · 控制台入口信息"
  echo "============================================================"
  echo "  访问地址 : ${url:-未配置}"
  echo "  账号     : ${usr:-未配置}"
  echo "  初始密码 : ${pass:-未配置}"
  echo "  数据库   : ${db:-sqlite}"
  echo "  配置文件 : ${ENV_FILE} (权限 600)"
  echo "============================================================"
}

show_otp() {
  if dc exec -T server test -f /data/.bootstrap_login_otp 2>/dev/null; then
    printf "首次登录 6 位引导验证码: "
    dc exec -T server cat /data/.bootstrap_login_otp
    echo ""
  else
    echo "当前无待读取的首次引导码（请先在浏览器登录页触发发送验证码，或检查是否已配置短信/邮箱通道）。"
  fi
}

cmd="${1:-menu}"
case "$cmd" in
  info|pass) show_info ;;
  otp) show_otp ;;
  status) dc ps -a ;;
  logs) dc logs --tail=80 -f server web ;;
  restart) dc restart server web && echo "已重启 AegisOps 中心端" ;;
  upgrade)
    shift || true
    bash "${WORK_DIR}/deploy/upgrade-center.sh" "$@"
    ;;
  menu|*)
    echo "=============== AegisOps 海滩云卫 管理菜单 ==============="
    echo "  1) 查看控制台地址、随机账号与初始密码"
    echo "  2) 读取首次登录 6 位引导验证码 (OTP)"
    echo "  3) 查看容器运行状态"
    echo "  4) 查看中心端实时日志"
    echo "  5) 重启中心端服务"
    echo "  0) 退出"
    echo "=========================================================="
    read -rp "请输入编号 [0-5]: " choice
    case "$choice" in
      1) show_info ;;
      2) show_otp ;;
      3) dc ps -a ;;
      4) dc logs --tail=80 -f server web ;;
      5) dc restart server web ;;
      *) exit 0 ;;
    esac
    ;;
esac
