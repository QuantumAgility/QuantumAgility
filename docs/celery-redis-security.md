# Celery and Redis security

Status: serializer, argument, claim, environment and output-limit controls are
implemented (0.18.1). Redis ACLs and credential separation are implemented in v0.18.2 Commit 3 (lab validated, not deployed). No deployment-specific values are recorded here.

## Implemented (0.18.1)

| Control | Where |
|---|---|
| JSON-only task, result and event serialization; accept list `["json"]` | `quantumweb/settings.py` |
| Remote control (`add_consumer`, `shutdown`, `rate_limit` broadcasts) and task events disabled | `quantumweb/settings.py` |
| Task argument is a single positive `int` job ID; any other type is logged and dropped | `scans/tasks.execute_job` |
| Atomic claim `queued -> running` (single `UPDATE ... WHERE status='queued'`); duplicate delivery is a no-op | `scans/tasks.execute_job` |
| Remote jobs routed only to the `scanner` queue; scanner worker refuses lab jobs, lab worker refuses remote jobs | `scans/job_views.launch`, `scans/tasks.execute_job` |
| Subprocesses get a minimal environment (no DB password, broker URL or Django secret) | `boundedproc.minimal_env` |
| Subprocess stdout/stderr bounded (worker 8 MiB, scanner commands 1 MiB, go-probe 1 MiB) and timeouts kill the process | `boundedproc.run_bounded` |
| Subprocess JSON parsed with `strict_loads` | `scans/tasks.py`, `cross_validation.py`, `wire_validation.py`, `assessment.py` |

Raw kombu content types (`application/data`, `application/text`) are accepted by
kombu but never deserialized; they reach the task as bytes and fail the job ID
type check.

## Historical findings (v0.18.1)

* The Redis password is passed as a `redis-server --requirepass` argument. It
  is visible in the container's command line (`docker inspect`, `/proc/1/cmdline`)
  and in the compose configuration.
* The broker URL with the password is in the environment of every application
  container (web, lab worker, scanner worker). Before 0.18.1 the scanner worker
  passed that environment, plus the database password and Django secret key, to
  `scanner.py` and from there to `openssl`/`ssh`.
* Celery masks the password in its banner and connection logs (`redis://:**@`).
* `Job.error` stores only exception type names, plus messages for authorization
  failures that the application itself produces; it does not include command
  lines or URLs.
* With the default early acknowledgement, a worker crash after claiming leaves
  the Job row `running`. Orphan reconciliation is planned for 0.18.3.

## Redis credential separation (v0.18.2 implementation)

Kombu's Redis transport shares bookkeeping keys between consumers (`unacked`,
`unacked_index`, `unacked_mutex`, `_kombu.binding.*`). A consumer that can
restore unacknowledged messages can read messages of other queues in the same
database, and Redis ACLs cannot restrict by database index. Key-pattern ACLs on a
single Redis therefore do not isolate the lab and scanner queues.

Implemented self-host layout:

| Instance | Queues | Users |
|---|---|---|
| `redis` (volume `redis-lab`) | `celery` (lab) | `qa-web` (producer), `qa-lab-worker` (consumer) |
| `redis-scanner` (volume `redis-scanner`, `remote-scanner` profile) | `scanner` | `qa-web` (producer), `qa-scanner-worker` (consumer) |

* `default` user disabled (`off`, no password) on both instances; passwords stored as SHA-256 in an
  ACL file mounted read-only as a secret (`aclfile`), never on the command line.
* Both instances run as `999:1000` with `cap_drop: ALL` and `no-new-privileges`
  (the image entrypoint's root `chown` step is skipped; a `docker restart` with
  dropped capabilities otherwise fails on the 0700 `appendonlydir`).
* Each container receives only the broker URL(s) it needs, from a secret file
  rather than an environment variable where the client supports it.
* Explicit per-command ACL allowlists, no pub/sub permissions; see `tools/redis_secrets.py`. Worker mingle, gossip and heartbeat are disabled.
* With the probe split (see `network-enforcement.md`), the probe has no Redis or
  database credentials at all.

## AOF persistence and the `default` user (Commit 5 finding)

Measured with the pinned `redis:7.4.8` image: when the server loads its AOF it
re-executes every `MULTI … EXEC` block under the **`default` user's** ACL. With
`default` at `-@all` each such block is rejected (`== CRITICAL == … NOPERM ACLs
rules changed between the moment the transaction was accumulated and the EXEC
call`) and its writes are silently dropped. Kombu writes its unacked ledger and
re-queued (restored) messages in transactions, so a broker restart lost them. The
Commit 3 integration test never restarted Redis and did not see this; the upgrade
rehearsal did (and a minimal reproduction: a two-command transaction by an ACL
user disappears after a restart).

Fix: `default` stays `off` with no password — nobody can authenticate as it and
new connections start unauthenticated (every command but `AUTH`/`HELLO` gets
`NOAUTH`) — but it carries exactly the commands that reach the AOF (`SELECT`,
`MULTI`, `EXEC` and the replicated writes of the two application users: `LPUSH`,
`RPUSH`, `RPOP`, `SADD`, `HSET`, `HDEL`, `ZADD`, `ZREM`, `SET`, `DEL`,
`PEXPIREAT`) on the application key patterns. No read, connection or scripting
command. Regression: `tests/test_broker_config.py` (exact rule) and
`tools/ci_broker_isolation.sh` (transaction written by the worker identity survives
`docker restart`, no `CRITICAL` in the log; failed before the fix, passes after).

Consequences:

* Secret sets generated with Commit 3 carry the old `default` line.
  `python3 tools/redis_secrets.py --verify secrets` compares each ACL file with
  this version's rules and the SHA-256 of the URL passwords and fails on any
  difference (`setup-selfhost.sh` runs it); regenerate the affected instance.
* The lab broker uses a **new volume, `redis-lab`**. An AOF written by the
  v0.18.1 server contains transactions on keys the new users may not touch (for
  example the `celeryev` binding); replaying it under the new ACL rejected 8
  transactions in the rehearsal. The v0.18.1 `redis` volume is not declared in
  the v0.18.2 compose file, so `down -v` cannot delete it and a rollback finds it
  unchanged. See `docs/upgrade-0.18.2.md`.

## Tests

* `scans/test_celery_security.py`: configuration, pickle/YAML/msgpack rejection
  at the kombu layer, raw content not deserialized, invalid job ID types, duplicate
  delivery, concurrent claim with one winner, queue routing in both directions,
  minimal subprocess environment, strict report parsing, output limit and timeout.
* `tests/test_boundedproc.py`: limits, timeouts, environment.
* A manual end-to-end check against a disposable Redis and a real Celery worker
  confirmed that a pickle message is refused ("Refusing to deserialize untrusted
  content") and that a JSON message with a string job ID is dropped.

## Commit 3 validation and operational limits

- Generate secrets with `python3 tools/redis_secrets.py secrets` as the deployment operator. Directory mode 0700; files 0444 for container UID access. Existing partial or unsafe sets are rejected. Back up securely; do not copy into images or Git.
- The self-host deployment uses file credentials; development and legacy CI may still use environment URLs. Host root/Docker administrators remain trusted. Redis traffic is not TLS encrypted on the internal backend.
- Before upgrading, drain both queues and back up Redis and PostgreSQL (`tools/broker_upgrade_check.py`, procedure in `docs/upgrade-0.18.2.md`). Queued legacy messages are never migrated to the new brokers; the old `scanner` queue must be empty or its messages explicitly discarded. Production scanner remains disabled.
- Disposable integration: 143 broker checks, 62 probe checks, 301 unit passes (4 separate SSH fixture passes), 94 Django passes; read-only runtime and full lab passed. Real broker jobs were claimed and rejected without authorization; no authorized remote scan was performed in this test.
- Commit 2 kernel tests were VM-only; saved-but-not-applied grant recovery, helper timeout and boot timing remain final integration checks. Early-ack orphan recovery remains v0.18.3.
