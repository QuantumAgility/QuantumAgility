#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -m venv "$tmp/venv"
p="$tmp/venv/bin/python"
"$p" -m pip install --require-hashes -r requirements.probe.lock
"$p" -m pip wheel --no-deps --wheel-dir "$tmp/wheels" .
"$p" -m pip install --no-deps "$tmp"/wheels/*.whl
"$p" -m pip check
cd "$tmp"
"$tmp/venv/bin/quantumagility" version
"$p" -c 'import importlib.util; assert all(importlib.util.find_spec(x) is None for x in ("django","celery","redis","psycopg"))'
echo STANDALONE_INSTALL_PASS
