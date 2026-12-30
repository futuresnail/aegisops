#!/usr/bin/env bash
set -euo pipefail

# AegisOps 海滩云卫 · 宝塔风格快捷管理命令 (/usr/local/bin/aops，兼容软链 aegisops)
# 自动识别 native (systemd 裸机) 与 docker (Docker Compose) 双模式
WORK_DIR="${AEGIS_INSTALL_DIR:-/opt/aegisops}"
ENV_FILE="${WORK_DIR}/deploy/.env"
COMPOSE_FILE="${WORK_DIR}/deploy/docker-compose.yml"

read_env() {
  local key="$1"
  [[ -f "$ENV_FILE" ]] || return 0
  awk -v k="$key" '/^[[:space:]]*#/ || /^[[:space:]]*$/ { next } { pos=index($0,"="); if (pos>0 && substr($0,1,pos-1)==k) { print substr($0,pos+1); exit } }' "$ENV_FILE"
}

detect_mode() {
  local m
  m="$(read_env AEGIS_INSTALL_MODE)"
  if [[ "$m" == "native" || "$m" == "docker" ]]; then
    echo "$m"
    return
  fi
  if [[ -f /etc/systemd/system/aegisops-center.service || -x "${WORK_DIR}/bin/aegisops-server" ]]; then
    echo "native"
  else
    echo "docker"
  fi
}

MODE="$(detect_mode)"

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
  echo "  运行模式 : ${MODE}"
  echo "  访问地址 : ${url:-未配置}"
  echo "  账号     : ${usr:-未配置}"
  echo "  初始密码 : ${pass:-未配置}"
  echo "  数据库   : ${db:-sqlite}"
  echo "  配置文件 : ${ENV_FILE} (权限 600)"
  echo "============================================================"
}

show_otp() {
  if [[ "$MODE" == "native" ]]; then
    local otp_file
    otp_file="$(read_env OPS_BOOTSTRAP_OTP_FILE)"
    otp_file="${otp_file:-${WORK_DIR}/data/.bootstrap_login_otp}"
    if [[ -f "$otp_file" ]]; then
      printf "首次登录 6 位引导验证码: "
      cat "$otp_file"
      echo ""
    else
      echo "当前无待读取的首次引导码（请先在浏览器登录页触发发送验证码，或检查是否已配置短信/邮箱通道）。"
    fi
  else
    if dc exec -T server test -f /data/.bootstrap_login_otp 2>/dev/null; then
      printf "首次登录 6 位引导验证码: "
      dc exec -T server cat /data/.bootstrap_login_otp
      echo ""
    else
      echo "当前无待读取的首次引导码（请先在浏览器登录页触发发送验证码，或检查是否已配置短信/邮箱通道）。"
    fi
  fi
}

show_status() {
  if [[ "$MODE" == "native" ]]; then
    systemctl status aegisops-center --no-pager -l
  else
    dc ps -a
  fi
}

show_logs() {
  if [[ "$MODE" == "native" ]]; then
    journalctl -u aegisops-center -n 80 -f --no-pager
  else
    dc logs --tail=80 -f server web
  fi
}

do_restart() {
  if [[ "$MODE" == "native" ]]; then
    systemctl restart aegisops-center && echo "已重启 AegisOps 中心端 (systemd)"
  else
    dc restart server web && echo "已重启 AegisOps 中心端 (docker)"
  fi
}

do_recover() {
  local extra_flag=""
  if [[ "${1:-}" == "--reset-2fa" ]]; then
    extra_flag="--reset-2fa"
  fi
  if [[ "$MODE" == "native" ]]; then
    set -a
    # shellcheck disable=SC1090
    [[ -f "$ENV_FILE" ]] && source "$ENV_FILE"
    set +a
    "${WORK_DIR}/bin/aegisops-server" --recover-login ${extra_flag}
  else
    dc exec -T server /app/ops-server --recover-login ${extra_flag}
  fi
}

cmd="${1:-menu}"
case "$cmd" in
  info|pass) show_info ;;
  otp) show_otp ;;
  status) show_status ;;
  logs) show_logs ;;
  restart) do_restart ;;
  recover)
    shift || true
    do_recover "${1:-}"
    ;;
  upgrade)
    shift || true
    bash "${WORK_DIR}/deploy/upgrade-center.sh" "$@"
    ;;
  menu|*)
    echo "=============== AegisOps 海滩云卫 管理菜单 (${MODE}) ==============="
    echo "  1) 查看控制台地址、随机账号与初始密码"
    echo "  2) 读取首次登录 6 位引导验证码 (OTP)"
    echo "  3) 查看服务运行状态"
    echo "  4) 查看中心端实时日志"
    echo "  5) 重启中心端服务"
    echo "  6) 应急恢复登录通道（清除误配的短信/SMTP，恢复 aops otp）"
    echo "  0) 退出"
    echo "====================================================================="
    read -rp "请输入编号 [0-6]: " choice
    case "$choice" in
      1) show_info ;;
      2) show_otp ;;
      3) show_status ;;
      4) show_logs ;;
      5) do_restart ;;
      6) do_recover ;;
      *) exit 0 ;;
    esac
    ;;
esac
