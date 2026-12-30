#!/bin/sh
set -eu

if [ -n "${OPS_NGINX_RELOAD_TOKEN:-}" ] && [ -x /usr/local/bin/ops-nginx-reloader ]; then
  /usr/local/bin/ops-nginx-reloader &
fi

exec nginx -g 'daemon off;'
