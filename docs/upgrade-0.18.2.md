# Upgrading to and rolling back from 0.18.2 — broker change

Status: **procedure only; requires separate approval before execution.** This
part covers the Redis/Celery broker change introduced in 0.18.2 (Commit 3,
corrected in Commit 5). The general maintenance-window structure, the shell
setup (`$DC`, `$BACKUP`, `active_jobs`, `row_counts`, `restore_check`,
`scanner_off`, `no_scanner_container`) and the invariants of
`docs/DEPLOY-0.18.1.md` apply unchanged unless stated here. No host-specific
value is recorded in this repository.

## What changes

| | 0.18.1 | 0.18.2 |
|---|---|---|
| Lab broker | `redis`, `--requirepass` on the command line, URL with password in every app container's environment | `redis`, ACL file (`aclfile`, SHA-256 hashes), `default` user off, per-identity URL in a secret file |
| Lab broker data | volume `quantumagility-selfhost_redis` | **new** volume `quantumagility-selfhost_redis-lab` |
| Scanner queue | `scanner` on the same Redis (service in the `remote-scanner` profile) | separate `redis-scanner` (profile only), volume `_redis-scanner` |
| Credentials | `QA_REDIS_PASSWORD` in `.env.selfhost` | `secrets/` (git-ignored, mode 0700): two ACL files, four URL files |
| Schema | migration head `scans 0011` | unchanged (`0011`): no schema migration, no schema rollback |

## Why the lab broker gets a new volume

Measured in the rehearsal: an AOF written by the 0.18.1 server, replayed by the
ACL-configured server, had 8 transactions rejected (keys such as the `celeryev`
binding are outside the new users' permissions; Redis 7.4 re-checks replayed
`MULTI/EXEC` blocks against the `default` user). Rejected transactions are lost
silently. A drained 0.18.1 broker holds nothing that must be carried over (only
kombu binding sets, recreated on first use). Therefore:

* the 0.18.2 lab broker starts on the empty `redis-lab` volume;
* the 0.18.1 `redis` volume is **not declared** in the 0.18.2 compose file, so no
  0.18.2 command (`up`, `down -v`) touches it, and a rollback starts the 0.18.1
  broker on exactly the data it stopped with (rehearsal: file digests identical);
* queued messages are never migrated: the upgrade is refused until both 0.18.1
  queues (`celery`, `scanner`) and the unacked ledger are empty.

Delete the old `redis` volume only after the release has been accepted and a
rollback is no longer wanted (separate decision).

## Pending-work check

`tools/broker_upgrade_check.py` runs inside an application container with that
container's own broker identity and prints one `UPGRADE_CHECK {json}` line (no
URL, no password). It counts every priority sub-queue, the unacked ledger
(`unacked_index` and the `unacked` hash) and the `queued`/`running` jobs, and exits 1 unless all are
zero. It is read-only.

```sh
# 0.18.1 (before the switch): the release worktree provides the script
CHECK="-v /path/to/release-worktree/tools/broker_upgrade_check.py:/ops/broker_upgrade_check.py:ro"
$DC run --rm --no-deps $CHECK worker python /ops/broker_upgrade_check.py --queues celery,scanner
# 0.18.2 (before a rollback): worker identity for the lab broker
$DC run --rm --no-deps -v "$PWD/tools/broker_upgrade_check.py:/ops/broker_upgrade_check.py:ro" worker \
    python /ops/broker_upgrade_check.py --queues celery
```

If it refuses:

* **queued messages / queued jobs** — the lab worker is still needed: keep it
  running (web stopped) until the check passes;
* **unacked deliveries** (a worker crashed after receiving a message) — with the
  worker stopped, re-queue them, then start the worker again. The rehearsal step
  `tools/rehearsal/broker_steps.py restore_unacked` shows the operation
  (kombu `restore_visible` with visibility timeout 0); the atomic claim makes a
  re-delivered, already processed job a no-op;
* **running jobs** with no worker progressing — stop and decide manually.
  Orphan reconciliation is v0.18.3 work; the rehearsal marks such a job
  `failed` explicitly (`fail_running`) and never re-runs it;
* **messages in the 0.18.1 `scanner` queue** — never migrated. Record them
  (`LRANGE scanner 0 -1` into `$BACKUP`) and delete the key only with explicit
  approval; remote scanning is disabled in 0.18.1 production, so the queue is
  expected to be empty.

## Upgrade steps (broker part)

Within the window of `DEPLOY-0.18.1.md` (web stopped first, drained, worker stopped):

1. **Check**: repeat the 0.18.1 check after stopping all producers and consumers; abort unless it passes; record the output in `$BACKUP`.
2. **Back up**: database as before (`pg_dump -Fc`, `restore_check`). Redis:
   `SAVE` with the old password via `REDISCLI_AUTH` (never on the command line),
   stop `redis`, then archive the volume read-only into `$BACKUP` and record
   `sha256sum` of the archive and of every file in the volume.
3. **Secrets** (as the deployment operator, in the production checkout):
   `python3 tools/redis_secrets.py secrets && python3 tools/redis_secrets.py --verify secrets`.
   `secrets/` is git-ignored and excluded from the build context. Back it up to the
   same protected location as `.env.selfhost`. Keep `QA_REDIS_PASSWORD` in
   `.env.selfhost`: 0.18.2 ignores it, a rollback needs it.
4. **Configuration check** (prints no secrets):
   `scanner_off`, and with the profile only for the check
   `$DC --profile remote-scanner config --format json | python3 tools/check_broker_isolation.py`.
5. **Start**: `$DC up -d --no-build redis` (healthy = answers `NOAUTH` to an
   unauthenticated `PING`), then the rest as in `DEPLOY-0.18.1.md`
   (`init` has no broker identity; web and worker read their URL files).
   Never start `redis-scanner` or the `remote-scanner` profile in production.
6. **Verify**: one lab job completes; `$DC logs redis | grep -c CRITICAL` is 0;
   the 0.18.2 check passes again with the worker identity.

## Rollback (broker part)

1. Stop web; wait for the 0.18.2 check (worker identity) to pass; stop worker
   (0.18.2); repeat the check with producers and consumers stopped before stopping redis.
2. Check out `v0.18.1`, tag the 0.18.1 image as `quantumagility:selfhost`,
   `scanner_off` with the 0.18.1 files.
3. `$DC up -d --no-build redis`, then the remaining services: the 0.18.1
   broker starts on its untouched `redis` volume with the original
   `QA_REDIS_PASSWORD`. No schema step.
4. Verify one lab job, evidence page, `tls_fingerprint`.

The `redis-lab` and `redis-scanner` volumes and `secrets/` remain; they hold no
work after a drained rollback.

## Rehearsal result (synthetic, disposable; not production)

`tools/rehearse_broker_upgrade.sh quantumagility:0.18.1 <0.18.2 runtime> <redis> <postgres> <out>`:
real 0.18.1 broker (`--requirepass`) and worker, synthetic jobs and evidence;
the check refused a queued message, an unacked delivery, a running job and a
message in the old `scanner` queue; drain (re-queue, explicit failure of the
crashed job, worker run) → check passes; PostgreSQL and Redis backups; reuse
experiment on a copy of the old volume (8 rejected transactions); new ACL
brokers on fresh volumes, no schema change, existing jobs and evidence intact,
new lab job through the ACL broker, broker restart without replay errors,
scanner disabled by default, remote job only through the scanner broker; old
password and cross-broker identities rejected; rollback with the original
password on the untouched volume, old worker processes a new job, evidence
identical and verifiable; both backups restore independently. Result and
evidence: `rehearsal` output directory (`result.txt`, `*.json`).
