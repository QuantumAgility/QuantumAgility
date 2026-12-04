#!/bin/sh
set -eu
umask 077
if [ ! -e .env.selfhost ]; then
  (set -C; printf 'DJANGO_SECRET_KEY=%s\nPOSTGRES_PASSWORD=%s\nQA_REDIS_PASSWORD=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env.selfhost)
fi
docker compose --env-file .env.selfhost -f compose.selfhost.yaml -p quantumagility-selfhost up -d --build
