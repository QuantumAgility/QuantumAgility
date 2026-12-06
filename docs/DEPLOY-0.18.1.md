# Deploying and rolling back 0.18.1

Status: **procedure only; requires separate approval before execution.**
Host-specific values (TLS host name, addresses, passwords) are read from the
running deployment and are never written to this repository, to logs or to
the terminal.

## Invariants

The procedure keeps the existing deployment structure:

* compose project `quantumagility-selfhost`, working directory = the production checkout;
* `.env.selfhost` (unchanged; it must **not** define `QA_ACTIVE_SCANNER`);
* `compose.selfhost.yaml` + `compose.https.yaml` overlay (always both files);
* the current `QA_TLS_HOST` / `QA_TLS_PORT`, taken from the running proxy;
* volumes `quantumagility-selfhost_postgres`, `_redis`, `_qa_caddy_data`,
  `_qa_caddy_config` (never removed; no `down -v`, no `volume rm`, no `prune`);
* the served TLS certificate (Caddy local CA) stays the same.

Remote scanning stays **off** through deployment and rollback:

* `QA_ACTIVE_SCANNER` is exported as `0` in every shell that runs compose, and
  compose also defaults it to `0`: web and worker reject remote authorizations
  and remote job launches (`Authorization.review` → "active scanner disabled").
* `COMPOSE_PROFILES` is unset: the `scanner` service is in the
  `remote-scanner` profile, so `docker compose up -d` never starts it. Never
  pass `--profile remote-scanner`.
* the effective compose configuration is checked with
  `tools/check_compose_scanner_off.py` before every `up`.
* no network policy file is mounted, so even an explicitly started scanner
  fails closed.

Other services on the host are not touched:

* The development compose project `quantumagility` (`compose.yaml`: `db`,
  `redis`, loopback-only ports) may still be running. It is **not** part of
  this deployment: never run plain `docker compose up/down` without `-p` and
  both `-f` files in the checkout. Its PostgreSQL data lives in the git-ignored
  `data/postgres/` directory **inside the production checkout**: never run
  `git clean` (any flags) or delete ignored files there. Retiring it is a
  separate decision.

## CI validity

A CI result is valid only for the exact commit it ran on. The run history is in
`docs/RELEASE-0.18.1.md` (run `47631944934` → `7f474bb`; later runs listed
there). A release tag may point to the commit of the latest successful run or
to a descendant that changes only `docs/` and `README.md`; anything else needs
a new CI run first:

```sh
CI_SHA=<full SHA of the latest successful CI run>
git diff --quiet "$CI_SHA" v0.18.1 -- . ':(exclude)docs' ':(exclude)README.md' \
  && echo "release tree = CI-validated tree"
```

## Common shell setup

Run every step below in one `bash` shell prepared like this. Nothing here
prints secret values.

```sh
set -euo pipefail
umask 077
cd /path/to/production/checkout
unset COMPOSE_PROFILES COMPOSE_FILE
export QA_ACTIVE_SCANNER=0
export COMPOSE_PROJECT_NAME=quantumagility-selfhost
# Existing HTTPS settings from the running proxy (not stored in .env.selfhost)
proxy_env() { docker inspect quantumagility-selfhost-proxy-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n "s/^$1=//p"; }
export QA_TLS_HOST="$(proxy_env QA_TLS_HOST)"
export QA_TLS_PORT="$(proxy_env QA_TLS_PORT)"
test -n "$QA_TLS_HOST" && test -n "$QA_TLS_PORT"
! grep -q '^QA_ACTIVE_SCANNER=' .env.selfhost
DC="docker compose -p quantumagility-selfhost --env-file .env.selfhost -f compose.selfhost.yaml -f compose.https.yaml"
BACKUP=/path/outside/repository/qa-backup-$(date -u +%Y%m%dT%H%MZ)   # mode 0700
mkdir -p "$BACKUP"
DB="docker exec quantumagility-selfhost-db-1 psql -U quantumagility -d quantumagility -v ON_ERROR_STOP=1 -At"
PG_PIN=postgres:16@sha256:33f923b05f64ca54ac4401c01126a6b92afe839a0aa0a52bc5aeb5cc958e5f20

# Active jobs in the database (must be 0 before backup or migration)
active_jobs() { $DB -c "select count(*) from scans_job where status in ('queued','running')"; }
# Broker queues and unacknowledged deliveries; the password is passed via the
# environment, never on the command line or in output
redis_backlog() {
  REDISCLI_AUTH="$(sed -n 's/^QA_REDIS_PASSWORD=//p' .env.selfhost)" \
  docker exec -e REDISCLI_AUTH quantumagility-selfhost-redis-1 sh -c \
    'for k in celery scanner; do printf "%s=%s " "$k" "$(redis-cli --no-auth-warning LLEN "$k")"; done; printf "unacked=%s\n" "$(redis-cli --no-auth-warning HLEN unacked)"'
}
# Effective compose configuration: scanner absent, QA_ACTIVE_SCANNER=0 (prints no secrets)
scanner_off() { $DC config --format json | python3 tools/check_compose_scanner_off.py; }
# No scanner container in any state
no_scanner_container() { test -z "$(docker ps -aq --filter label=com.docker.compose.project=quantumagility-selfhost --filter label=com.docker.compose.service=scanner)"; }
# Fingerprint of the certificate served by Caddy
tls_fingerprint() { openssl s_client -connect "$QA_TLS_HOST:$QA_TLS_PORT" -servername "$QA_TLS_HOST" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256; }
# Row counts of every table in the public schema
row_counts() { # $1 = psql command prefix
  $1 -c "select table_name || ' ' || (xpath('/row/c/text()', query_to_xml('select count(*) as c from public.' || quote_ident(table_name), false, true, '')))[1]::text from information_schema.tables where table_schema='public' and table_type='BASE TABLE' order by 1"
}
# Restore a dump into a throw-away PostgreSQL without network and compare row
# counts with a reference file. Runs in a subshell: its EXIT trap always removes
# the container and its anonymous volume, also on timeout or restore error, and
# a failure returns non-zero without closing the interactive shell.
restore_check() ( # $1 = dump file, $2 = reference row counts, $3 = output file
  set -euo pipefail
  R="qa-restore-check-$$"
  trap 'docker rm -f -v "$R" >/dev/null 2>&1 || true' EXIT
  docker run -d --rm --name "$R" --network none -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" "$PG_PIN" >/dev/null
  # TCP check: the image's initdb phase only listens on the Unix socket
  ready=0
  for _ in $(seq 1 "${RESTORE_READY_TIMEOUT:-60}"); do
    if docker exec "$R" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then echo "restore check: PostgreSQL not ready within ${RESTORE_READY_TIMEOUT:-60} s" >&2; exit 1; fi
  docker exec "$R" createdb -h 127.0.0.1 -U postgres restorecheck
  docker exec -i "$R" pg_restore -h 127.0.0.1 -U postgres -d restorecheck --no-owner --exit-on-error < "$1"
  row_counts "docker exec $R psql -h 127.0.0.1 -U postgres -d restorecheck -v ON_ERROR_STOP=1 -At" > "$3"
  diff "$2" "$3"
  echo "restore check: ok"
)
```

`tools/check_compose_scanner_off.py` fails closed: invalid JSON, a missing
`init`, `web` or `worker` service, an unreadable `environment`, any
`QA_ACTIVE_SCANNER` other than `"0"` or an enabled `scanner` service all exit
non-zero. It is run from the checkout. Before step 6
the checkout is still 0.18.0, which does not have it: run it from the 0.18.1
release worktree (`python3 /path/to/release-worktree/tools/check_compose_scanner_off.py`),
or skip `scanner_off` until step 6. It was verified against the production
`.env.selfhost` with the 0.18.1 compose files, including negative controls
(`COMPOSE_PROFILES=remote-scanner`, `--profile remote-scanner`,
`QA_ACTIVE_SCANNER=1` all fail).

## Deployment

### Before the maintenance window (no downtime)

1. **Build from the clean release commit** in a separate clone or worktree,
   not in the production checkout:
   `tools/release_build.sh v0.18.1 quantumagility:0.18.1` (clean `git archive`
   context, `--no-cache`, manifest commit/tree check, runtime content check).
   Run the CI-validity check above against the tag.
2. **Read-only preflight**, saved to `$BACKUP/preflight.txt`:
   * `docker ps -a --filter label=com.docker.compose.project=quantumagility-selfhost --format '{{.Names}} {{.Image}} {{.Status}}'`
     and the image IDs (`docker inspect -f '{{.Name}} {{.Image}}' $(docker ps -q --filter label=com.docker.compose.project=quantumagility-selfhost)`);
   * `docker volume inspect quantumagility-selfhost_postgres quantumagility-selfhost_redis quantumagility-selfhost_qa_caddy_data quantumagility-selfhost_qa_caddy_config --format '{{.Name}} {{.CreatedAt}}'`;
   * `tls_fingerprint`;
   * `active_jobs`, `redis_backlog`;
   * `docker compose ls -a` and the development project containers
     (`docker ps -a --filter label=com.docker.compose.project=quantumagility --format '{{.Names}} {{.Status}} {{.Ports}}'`):
     record whether they run; do not change them.
   * `git -C /path/to/production/checkout status --porcelain` is empty.

### Maintenance window

3. **Close job admission**: `$DC stop web`. The proxy stays up and answers
   502; no new job can be created (jobs are only created through web).
4. **Drain**: wait until `active_jobs` is `0` and `redis_backlog` shows
   `celery=0 scanner=0 unacked=0` (poll for at most 10 minutes). If a job stays
   `running` without a worker making progress, **stop here** and decide
   manually; do not edit job rows as part of the deployment (orphan
   reconciliation is v0.18.3 work).
5. **Stop execution**:
   `$DC stop worker scanner && $DC rm -f scanner && no_scanner_container`.
   Check `active_jobs` and `redis_backlog` once more: both must still be zero.
6. **Back up** (web, worker and scanner are stopped; the database is quiescent):
   1. `docker exec quantumagility-selfhost-db-1 pg_dump -U quantumagility -Fc quantumagility > "$BACKUP/qa-0.18.0.dump"`
      then `sha256sum "$BACKUP/qa-0.18.0.dump" > "$BACKUP/qa-0.18.0.dump.sha256"`.
   2. Readability: `docker exec -i quantumagility-selfhost-db-1 pg_restore --list < "$BACKUP/qa-0.18.0.dump" > "$BACKUP/qa-0.18.0.toc"`
      succeeds and lists `scans_authorization`, `scans_job` and the evidence tables.
   3. Restorability, in a throw-away container without network:
      ```sh
      row_counts "$DB" > "$BACKUP/rows-live.txt"
      restore_check "$BACKUP/qa-0.18.0.dump" "$BACKUP/rows-live.txt" "$BACKUP/rows-restored.txt"
      test -z "$(docker ps -aq --filter name=qa-restore-check)"
      ```
      Do not continue unless it prints `restore check: ok` (row counts
      identical) and no `qa-restore-check` container is left.
   4. Files: `cp -a assurance-local reports "$BACKUP/"` and
      `(cd "$BACKUP" && find assurance-local reports -type f -exec sha256sum {} +) > "$BACKUP/files.sha256"`.
      `.env.selfhost` is not changed by the deployment and is not copied.
   5. Previous image: `docker tag quantumagility:selfhost quantumagility:0.18.0`.
7. **Update the checkout** to the release: `git fetch --tags && git checkout --detach v0.18.1`;
   `git status --porcelain` must be empty. No `git clean`.
8. **Switch the image**: `docker tag quantumagility:0.18.1 quantumagility:selfhost`.
9. **Check the effective configuration**: `scanner_off` → `scanner off: ok`.
10. **Infrastructure and migration**, without starting web or worker:
    * `$DC up -d --no-build --no-deps db redis proxy` (recreated because the
      image reference is now a digest of the same image — verified identical
      image IDs; volumes are kept);
    * wait for `db` to be healthy;
    * `$DC run --rm --no-deps init` → migrations 0009–0011 and `register_methods`;
    * `$DC run --rm --no-deps web python manage.py showmigrations scans` ends with `[X] 0011_…`.
11. **Review authorizations**:
    `$DC run --rm --no-deps web python manage.py review_authorizations --dry-run`,
    then without `--dry-run`.
12. **Reopen**: `scanner_off && $DC up -d --no-build` (starts init, web,
    worker; never scanner) and `no_scanner_container`.

### Verification (end of the window)

* `$DC ps --services --filter status=running` lists no `scanner`; `no_scanner_container`.
* `$DC exec web python manage.py shell -c "from django.conf import settings; print(settings.QA_ACTIVE_SCANNER)"` → `False`.
* `$DC exec web cat /app/BUILD-MANIFEST.json` shows the release commit.
* Volumes: the `CreatedAt` values equal those in `preflight.txt`.
* `tls_fingerprint` equals the preflight value (Caddy CA and certificate preserved).
* HTTPS login with OTP; the assurance evidence page shows the v0.13 bundle
  as legacy and the v0.14 bundle as `dual-v1` with `pq_signature_verified: true`.
* One lab job (`validation`) completes; `active_jobs` returns to `0`.
* The development project containers are in the state recorded in `preflight.txt`.

### Estimated window

Measured on this host or in the synthetic rehearsal: database ≈ 10 MB, dump and
restore check well under a minute, each migration step a few seconds, the
image build happens before the window.

| Phase | Planned |
|---|---|
| Close admission, drain, stop execution (steps 3–5) | 2–10 min (depends on running jobs) |
| Backup, restore check, file copy, image tag (step 6) | 3–5 min |
| Checkout, config check, infrastructure recreate, migrations, review (7–11) | 3–5 min |
| Reopen and verification incl. OTP login and lab job (12) | 5–10 min |
| **Total** | **≈ 15–30 min; announce 45 min**, plus ≈ 20 min if a rollback is needed |

## Rollback

Keep the **0.18.1 compose files** (checkout stays on `v0.18.1`) during
rollback: they keep the scanner out of `up -d` and remote admission off, and
their web command works with both images (the 0.18.0 image collects static
files at start, which was tested). Do **not** restore the 0.18.0
`compose.selfhost.yaml` (it starts the scanner and hard-codes
`QA_ACTIVE_SCANNER=1`), and do not start the `remote-scanner` profile.

Use the common shell setup (with `QA_ACTIVE_SCANNER=0` and `COMPOSE_PROFILES`
unset) and a new `$BACKUP` directory.

### R1. Close admission and stop execution — always first

`$DC stop web`, wait for `active_jobs` = `0` and an empty `redis_backlog`,
then `$DC stop worker`; `no_scanner_container`. **No schema migration runs
while web or worker is running.**

### R2. Preserve 0.18.1-only data (only if migrations 0009–0011 were applied)

The schema rollback drops the private network approvals, their audit trail and
the re-authorization flags (table below). Keep them before touching the schema:

1. Full dump of the 0.18.1 state: `pg_dump -Fc` to `"$BACKUP/qa-0.18.1-pre-rollback.dump"`,
   checksum, `pg_restore --list`, then
   `row_counts "$DB" > "$BACKUP/rows-0.18.1.txt"` and
   `restore_check "$BACKUP/qa-0.18.1-pre-rollback.dump" "$BACKUP/rows-0.18.1.txt" "$BACKUP/rows-0.18.1-restored.txt"`.
2. Separate export of the columns that will be dropped:
   ```sh
   $DB -c "\copy (select id, private_network_approved_by_id, private_network_justification, private_network_approved_at, private_network_valid_until, private_network_target_sha256, private_network_revoked, requires_reauthorization, reauthorization_reason from scans_authorization order by id) to stdout with csv header" > "$BACKUP/authorization-0.18.1-columns.csv"
   ```
   Check that the CSV has one row per authorization (`select count(*) from scans_authorization`).

### R3. Schema rollback (web and worker stopped, 0.18.1 image still tagged)

`$DC run --rm --no-deps web python manage.py migrate scans 0008_asset_port_asset_protocol_asset_server_name_and_more`,
then `showmigrations scans` ends with `[X] 0008_…` and no `0009`–`0011` applied.
Skip R2–R3 if `init` failed before applying 0009 (check `showmigrations` first).

### R4. Switch back to the 0.18.0 image and start

1. `docker tag quantumagility:0.18.0 quantumagility:selfhost`
2. `scanner_off` → `scanner off: ok`
3. `$DC up -d --no-build --force-recreate init web worker` (init runs the
   0.18.0 `migrate`, a no-op at 0008); `no_scanner_container`.
4. Verify: login, evidence page, one lab job, `tls_fingerprint` and volume
   `CreatedAt` unchanged.

### R5. If the schema rollback fails

Keep web and worker stopped. Restore the 0.18.0 dump taken in step 6 into the
database (`docker exec -i quantumagility-selfhost-db-1 pg_restore -U quantumagility -d quantumagility --clean --if-exists --exit-on-error < "$BACKUP/qa-0.18.0.dump"`),
compare `row_counts` with `rows-live.txt` from step 6.3, then continue with R4.
Everything written under 0.18.1 after the deployment is then only in the
R2 dump.

### What a schema rollback loses

Measured in the rehearsal (`tools/rehearse_migration.sh`), migration 0011 → 0008:

| Dropped column | Meaning |
|---|---|
| `private_network_approved_by_id`, `_justification`, `_approved_at`, `_valid_until`, `_target_sha256`, `_revoked` | All private network approvals and their audit trail |
| `requires_reauthorization`, `reauthorization_reason` | Migration/review flags |

They survive only in the R2 dump and CSV. Kept: every asset, authorization
(including 0.18.1-format `target_snapshot` JSON), job, scan and evidence
record. All evidence records still verify with the 0.18.0 code.
Authorizations created under 0.18.1 do not satisfy 0.18.0 snapshot equality
and therefore stay unusable for remote scans (fail-closed); lab authorizations
keep working, and new authorizations can be created.

## Rehearsal result (synthetic PostgreSQL, not production)

0.18.0 image: migrate, seed (lab, TLS and SSH remote authorizations, one real lab
job, two evidence records) → 0.18.1 image: migrate 0009–0011,
`review_authorizations` (both remote authorizations flagged as legacy),
real lab job, private asset with approval → 0.18.1 image: migrate back to 0008 →
0.18.0 image: new lab authorization and real lab job. No row lost, all four
evidence records verified with the 0.18.0 code, remote authorizations not
permitted after rollback, eight columns dropped as listed above.
