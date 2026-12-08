#!/usr/bin/env bash
set -euo pipefail
trivy=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
mkdir "$out/cache"
docker run --rm --user "$(id -u):$(id -g)" -v "$out/cache:/cache" "$trivy" image --cache-dir /cache --download-db-only
status=0
for image in "$@"; do
    docker save "$image" -o "$out/image.tar"
    docker run --rm --user "$(id -u):$(id -g)" --network none -v "$out:/data:ro" -v "$out/cache:/cache" "$trivy" image --cache-dir /cache --skip-db-update --skip-java-db-update --offline-scan --scanners vuln --format json --input /data/image.tar > "$out/report.json"
    python3 tools/security_gate.py "$out/report.json" security/high-baseline.json || status=1
done
exit "$status"
