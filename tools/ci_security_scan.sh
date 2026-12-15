#!/usr/bin/env bash
set -euo pipefail
trivy=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
[[ $# == 2 ]] || { echo "Usage: $0 runtime-image probe-image" >&2; exit 2; }
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
reports=$(realpath -m "${QA_SECURITY_REPORT_DIR:-security-reports}")
mkdir -p "$reports"
mkdir "$out/cache"
docker run --rm --user "$(id -u):$(id -g)" -v "$out/cache:/cache" "$trivy" image --cache-dir /cache --download-db-only
status=0
for variant in runtime probe; do
    image=$1; shift
    id=$(docker image inspect --format '{{.Id}}' "$image")
    docker save "$id" -o "$out/image.tar"
    python3 tools/verify_image_archive.py "$out/image.tar" "$id" > "$reports/$variant.image-id"
    config_id=$(cat "$reports/$variant.image-id")
    docker run --rm --user "$(id -u):$(id -g)" --network none -v "$out:/data:ro" -v "$out/cache:/cache" "$trivy" image --cache-dir /cache --skip-db-update --skip-java-db-update --offline-scan --scanners vuln --format json --input /data/image.tar > "$reports/$variant.raw.json"
    python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(r["Metadata"]["ImageID"] != sys.argv[2])' "$reports/$variant.raw.json" "$config_id"
    report="$reports/$variant.raw.json"
    if [[ -n "${QA_SIGNED_VEX_DIR:-}" ]]; then
        python3 tools/signed_vex_gate.py "$report" "$QA_SIGNED_VEX_DIR/scoped.openvex.json" "$QA_SIGNED_VEX_DIR/scoped.sigstore.json" security/vex/review-key.pub "$config_id" "$variant" "$reports/$variant.filtered.json"
        report="$reports/$variant.filtered.json"
    fi
    python3 tools/signed_not_affected_gate.py "$report" security/vex/not-affected security/vex/review-key.pub "$config_id" "$variant" "$reports/$variant.not-affected.json" "$reports/$variant.not-affected-audit.json" "$out/image.tar" "$id"
    report="$reports/$variant.not-affected.json"
    policy="security/vex/packages/openssh-debian13-amd64"

    python3 tools/signed_package_gate.py \
        "$report" \
        "$policy.json" \
        "$policy.sigstore.json" \
        security/vex/review-key.pub \
        "$config_id" \
        "$reports/$variant.package-filtered.json" --docker-id "$id" --archive "$out/image.tar" \
        | tee "$reports/$variant.package-verification.log"

    report="$reports/$variant.package-filtered.json"

    python3 tools/security_gate.py "$report" security/high-baseline.json || status=1
done
exit "$status"
