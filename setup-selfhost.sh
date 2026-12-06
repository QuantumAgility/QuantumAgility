#!/bin/sh
set -eu
umask 077
if [ ! -e .env.selfhost ]; then
  (set -C; printf 'DJANGO_SECRET_KEY=%s\nPOSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env.selfhost)
fi
python3 tools/redis_secrets.py secrets
docker compose --env-file .env.selfhost -f compose.selfhost.yaml -p quantumagility-selfhost up -d --build
