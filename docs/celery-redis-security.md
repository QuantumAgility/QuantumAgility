# Celery and Redis security

Status: serializer, argument, claim, environment and output-limit controls are
implemented (0.18.1). Redis ACLs and credential separation are a **design** for
v0.18.2. No deployment-specific values are recorded here.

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

## Findings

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

## Redis credential separation (v0.18.2 design)

Kombu's Redis transport shares bookkeeping keys between consumers (`unacked`,
`unacked_index`, `unacked_mutex`, `_kombu.binding.*`). A consumer that can
restore unacknowledged messages can read messages of other queues in the same
database, and Redis ACLs cannot restrict by database index. Key-pattern ACLs on a
single Redis therefore do not isolate the lab and scanner queues.

Recommended layout:

| Instance | Queues | Users |
|---|---|---|
| `redis` | `celery` (lab) | `qa-web` (producer), `qa-lab-worker` (consumer) |
| `redis-scanner` | `scanner` | `qa-web` (producer), `qa-scanner-worker` (consumer) |

* `default` user disabled on both instances; passwords stored as SHA-256 in an
  ACL file mounted read-only as a secret (`aclfile`), never on the command line.
* Each container receives only the broker URL(s) it needs, from a secret file
  rather than an environment variable where the client supports it.
* Command categories limited to what kombu needs (`+@list +@set +@hash
  +@sortedset +@string +@pubsub +@connection +@transaction +@keyspace -@dangerous
  -select -config -debug -module`); verify against the pinned kombu version
  before enforcing.
* With the probe split (see `network-enforcement.md`), the probe has no Redis or
  database credentials at all.

## Tests

* `scans/test_celery_security.py`: configuration, pickle/YAML/msgpack rejection
  at the kombu layer, raw content not deserialized, invalid job ID types, duplicate
  delivery, concurrent claim with one winner, queue routing in both directions,
  minimal subprocess environment, strict report parsing, output limit and timeout.
* `tests/test_boundedproc.py`: limits, timeouts, environment.
* A manual end-to-end check against a disposable Redis and a real Celery worker
  confirmed that a pickle message is refused ("Refusing to deserialize untrusted
  content") and that a JSON message with a string job ID is dropped.
