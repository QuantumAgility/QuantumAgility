#!/usr/bin/env bash
# v0.18.0 -> v0.18.1 migration ve rollback provası (sentetik PostgreSQL; production'a dokunmaz).
# Kullanım: tools/rehearse_migration.sh <v0.18.0-image> <v0.18.1-runtime-image> <postgres-image> <çıktı-dizini>
set -euo pipefail
OLD="${1:?v0.18.0 image required}"
NEW="${2:?v0.18.1 image required}"
PG="${3:?postgres image required}"
OUT="${4:?output directory required}"
HERE="$(cd "$(dirname "$0")" && pwd)"
NAME="qa-rehearsal-$$-${RANDOM}"
PW="$(openssl rand -hex 16)"
POLICY="$(mktemp -d)"
mkdir -p "${OUT}"
cleanup() { docker rm -f -v "${NAME}-db" >/dev/null 2>&1 || true; docker network rm "${NAME}" >/dev/null 2>&1 || true; rm -rf "${POLICY}"; }
trap cleanup EXIT
cat > "${POLICY}/policy.json" <<'EOF'
{"schema":"qa-network-policy-1","protected_networks":[{"network":"172.30.10.0/24","label":"rehearsal"}],"private_networks":["10.20.0.0/16"]}
EOF
chmod 0755 "${POLICY}"; chmod 0644 "${POLICY}/policy.json"
docker network create --internal "${NAME}" >/dev/null
docker run -d --name "${NAME}-db" --network "${NAME}" -e POSTGRES_USER=quantumagility -e POSTGRES_DB=quantumagility -e POSTGRES_PASSWORD="${PW}" "${PG}" >/dev/null
for _ in $(seq 1 30); do docker exec "${NAME}-db" pg_isready -U quantumagility >/dev/null 2>&1 && break; sleep 1; done
COMMON=(--rm --network "${NAME}" -v "${HERE}/rehearsal:/rehearsal:ro" -w /app -e QA_DB_HOST="${NAME}-db" -e QA_DB_PORT=5432
        -e POSTGRES_PASSWORD="${PW}" -e DJANGO_SECRET_KEY=rehearsal -e QA_BROKER_URL=memory:// -e QA_CONTAINER_MODE=1)
NEWENV=(-v "${POLICY}/policy.json:/run/qa/network-policy.json:ro" -e QA_NETWORK_POLICY=/run/qa/network-policy.json -e QA_ACTIVE_SCANNER=0)

step() { # <etiket> <image> <ek docker argümanları...> -- <komut...>
  local label="$1" image="$2"; shift 2
  local extra=(); while [ "$1" != "--" ]; do extra+=("$1"); shift; done; shift
  echo "== ${label}"
  docker run "${COMMON[@]}" "${extra[@]}" "${image}" "$@" > "${OUT}/${label}.log" 2>&1 || { tail -30 "${OUT}/${label}.log"; exit 1; }
  grep '^SUMMARY ' "${OUT}/${label}.log" | sed 's/^SUMMARY //' > "${OUT}/${label}.json" || true
}

step 01-old-migrate      "${OLD}" -- python manage.py migrate -v 0
step 02-old-seed         "${OLD}" -- python /rehearsal/steps.py old_seed
step 03-new-migrate      "${NEW}" "${NEWENV[@]}" -- python manage.py migrate -v 1
step 04-new-review-lab   "${NEW}" "${NEWENV[@]}" -- python /rehearsal/steps.py new_after_migrate
step 05-new-rollback     "${NEW}" "${NEWENV[@]}" -- python manage.py migrate scans 0008_asset_port_asset_protocol_asset_server_name_and_more -v 1
step 06-old-after        "${OLD}" -- python /rehearsal/steps.py old_after_rollback

python3 - "${OUT}" <<'EOF'
import json, sys, os
out = sys.argv[1]
load = lambda n: json.load(open(os.path.join(out, n + ".json")))
seed, new, old = load("02-old-seed"), load("04-new-review-lab"), load("06-old-after")
problems = []
# Rollback öncesindeki her evidence kaydı aynı özetle korunmalı ve eski kodla doğrulanmalı
before = {e["pk"]: e["sha256"] for e in new["evidence"]}
after = {e["pk"]: e["sha256"] for e in old["evidence"]}
if any(after.get(pk) != sha for pk, sha in before.items()): problems.append("evidence changed by rollback")
if not all(e["verify"] for e in old["evidence"]): problems.append("evidence verification failed after rollback")
if not all(e["verify"] for e in new["evidence"]): problems.append("evidence verification failed after migration")
for name in ("Asset", "Authorization", "Job", "Scan", "EvidenceRecord"):
    if old["counts"][name] < new["counts"][name]: problems.append(f"{name} rows lost by rollback")
flags = {a["asset"]: a.get("requires_reauthorization") for a in new["authorizations"]}
if not (flags.get("tls") and flags.get("ssh")): problems.append("legacy remote snapshots were not flagged")
if any(a["permits"] for a in new["authorizations"] if a["mode"] in ("tls", "ssh")): problems.append("remote authorization permitted with QA_ACTIVE_SCANNER=0")
if not any(j["status"] == "completed" for j in old["jobs"][len(new["jobs"]):]): problems.append("lab job after rollback did not complete")
lost = sorted(set(new["authorization_columns"]) - set(old["authorization_columns"]))
report = {"seed_counts": seed["counts"], "after_migration_counts": new["counts"], "after_rollback_counts": old["counts"],
          "evidence_preserved": len(before), "columns_dropped_by_rollback": lost,
          "remote_after_rollback_permits": {a["asset"]: a["permits"] for a in old["authorizations"] if a["mode"] in ("tls", "ssh")},
          "problems": problems}
json.dump(report, open(os.path.join(out, "rehearsal-report.json"), "w"), indent=2)
print(json.dumps(report, indent=2))
sys.exit(1 if problems else 0)
EOF
echo "rehearsal ok"
