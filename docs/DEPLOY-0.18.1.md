# Deploying and rolling back 0.18.1

Status: **procedure only; requires separate approval before execution.**
Host-specific values (TLS host name, addresses, passwords) are read from the
running deployment and are never written to this repository.

## Invariants

The procedure keeps the existing deployment structure:

* compose project `quantumagility-selfhost`, working directory = the production checkout;
* `.env.selfhost` (unchanged; it must **not** define `QA_ACTIVE_SCANNER`);
* `compose.selfhost.yaml` + `compose.https.yaml` overlay;
* the current `QA_TLS_HOST` / `QA_TLS_PORT`, taken from the running proxy;
* volumes `quantumagility-selfhost_postgres`, `_redis`, `_qa_caddy_data`,
  `_qa_caddy_config` (never removed; no `down -v`).

Remote scanning stays **off** through deployment and rollback:

* `QA_ACTIVE_SCANNER` defaults to `0` in compose: web and worker reject remote
  authorizations and remote job launches (`Authorization.review` →
  "active scanner disabled").
* the `scanner` service is in the `remote-scanner` profile: plain
  `docker compose up -d` never starts it.
* no network policy file is mounted, so even an explicitly started scanner
  fails closed.

## Common shell setup

```sh
cd /path/to/production/checkout
export COMPOSE_PROJECT_NAME=quantumagility-selfhost
# Existing HTTPS settings from the running proxy (not stored in .env.selfhost)
export QA_TLS_HOST="$(docker inspect quantumagility-selfhost-proxy-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^QA_TLS_HOST=//p')"
export QA_TLS_PORT="$(docker inspect quantumagility-selfhost-proxy-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^QA_TLS_PORT=//p')"
test -n "$QA_TLS_HOST" && test -n "$QA_TLS_PORT"
! grep -q '^QA_ACTIVE_SCANNER=' .env.selfhost
DC="docker compose -p quantumagility-selfhost --env-file .env.selfhost -f compose.selfhost.yaml -f compose.https.yaml"
```

## Deployment

1. **Preflight (read-only)**
   * No active job:
     `docker exec quantumagility-selfhost-db-1 psql -U quantumagility -d quantumagility -Atc "select count(*) from scans_job where status in ('queued','running')"` → `0`.
   * Record current image IDs: `docker ps --filter label=com.docker.compose.project=quantumagility-selfhost --format '{{.Names}} {{.Image}}'`.
2. **Back up**
   * `docker exec quantumagility-selfhost-db-1 pg_dump -U quantumagility -Fc quantumagility > <backup-dir>/qa-0.18.0-<date>.dump` (outside the repository, mode 0600).
   * Copy `assurance-local/` and `reports/` to the backup directory.
   * `docker tag quantumagility:selfhost quantumagility:0.18.0`.
3. **Stop and remove the remote scanner** (with the 0.18.0 compose files still checked out):
   `$DC stop scanner && $DC rm -f scanner`
4. **Update the checkout** to the release commit (`git fetch && git checkout v0.18.1`).
   Confirm `git status --porcelain` is empty.
5. **Build from the clean commit**:
   `tools/release_build.sh v0.18.1 quantumagility:0.18.1` (clean `git archive`
   context, `--no-cache`, manifest/commit/tree check, runtime content check), then
   `docker tag quantumagility:0.18.1 quantumagility:selfhost`.
6. **Start without building**: `$DC up -d --no-build`
   * `init` runs `migrate` (0009–0011) and `register_methods`.
   * db, redis and proxy are recreated because their image references are now
     digests of the same images; their volumes, including Caddy certificates,
     are kept.
7. **Review authorizations**:
   `$DC run --rm --no-deps web python manage.py review_authorizations --dry-run`, then without `--dry-run`.
8. **Verify**
   * `$DC ps --services --filter status=running` lists no `scanner`.
   * `$DC exec web python manage.py shell -c "from django.conf import settings; print(settings.QA_ACTIVE_SCANNER)"` → `False`.
   * `$DC exec web cat /app/BUILD-MANIFEST.json` shows the release commit.
   * HTTPS login with OTP; the assurance evidence page shows the v0.13 bundle
     as legacy and the v0.14 bundle as `dual-v1` with `pq_signature_verified: true`.
   * One lab job (`validation`) completes.

## Rollback

Keep the **0.18.1 compose files** during rollback: they keep the scanner out of
`up -d` and remote admission off, and their web command works with both images
(the 0.18.0 image collects static files at start, which was tested).

* **Migrations not applied yet**: `docker tag quantumagility:0.18.0 quantumagility:selfhost && $DC up -d --no-build`.
* **Migrations applied**:
  1. With the 0.18.1 image still deployed:
     `$DC run --rm --no-deps web python manage.py migrate scans 0008_asset_port_asset_protocol_asset_server_name_and_more`
  2. `docker tag quantumagility:0.18.0 quantumagility:selfhost`
  3. `$DC up -d --no-build --force-recreate init web worker`
  4. Do **not** start the `remote-scanner` profile and do **not** restore the
     0.18.0 `compose.selfhost.yaml` (it starts the scanner and hard-codes
     `QA_ACTIVE_SCANNER=1`).
* **Schema rollback fails**: `$DC stop web worker`, restore the dump
  (`pg_restore --clean --if-exists -U quantumagility -d quantumagility`), then step 2–3.

### What a schema rollback loses

Measured in the rehearsal (`tools/rehearse_migration.sh`), migration 0011 → 0008:

| Dropped column | Meaning |
|---|---|
| `private_network_approved_by_id`, `_justification`, `_approved_at`, `_valid_until`, `_target_sha256`, `_revoked` | All private network approvals and their audit trail |
| `requires_reauthorization`, `reauthorization_reason` | Migration/review flags |

Kept: every asset, authorization (including 0.18.1-format `target_snapshot`
JSON), job, scan and evidence record. All evidence records still verify with the
0.18.0 code. Authorizations created under 0.18.1 do not satisfy 0.18.0 snapshot
equality and therefore stay unusable for remote scans (fail-closed); lab
authorizations keep working, and new authorizations can be created.

## Rehearsal result (synthetic PostgreSQL, not production)

0.18.0 image: migrate, seed (lab, TLS and SSH remote authorizations, one real lab
job, two evidence records) → 0.18.1 image: migrate 0009–0011,
`review_authorizations` (both remote authorizations flagged as legacy),
real lab job, private asset with approval → 0.18.1 image: migrate back to 0008 →
0.18.0 image: new lab authorization and real lab job. No row lost, all four
evidence records verified with the 0.18.0 code, remote authorizations not
permitted after rollback, eight columns dropped as listed above.
