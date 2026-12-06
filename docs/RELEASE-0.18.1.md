# QuantumAgility 0.18.1 — release candidate 1

Status: **RC1, CI passed on `7f474bb`; not deployed; deployment needs separate approval.** Branch `hardening/v0.18.1`.
Deployment-specific values are not recorded here.

## Summary

Security hardening release. No new assessment features.

| Area | Change |
|---|---|
| Evidence parsing | Strict JSON (duplicate keys, NaN/Infinity, overflow, surrogates, depth, encoding) on every evidence path |
| Evidence verification | Typed errors; verifier-controlled `accepted_policies`; explicit `allow_legacy` for v0.13; `signature_security` labels; key snapshot (no TOCTOU); OpenSSL verdict separation (`VerifierFailure` ≠ invalid signature); public test keys always rejected outside tests |
| Regression corpus | Deterministic synthetic v0.13, v0.14 dual, classical-v1 and pq-v1 bundles with baselines recorded from the 0.18.0 verifier |
| TLS SNI | RFC 6066 validation; the pinned IP is never sent as SNI |
| SSH | Canonical host keys (cryptography), per-job known_hosts (0700/0600), fingerprint bound to authorization |
| Network policy | Shared `netpolicy` module; global unicast only by default; RFC 1918 only with explicit, digest-bound, superuser (OTP) approval; metadata endpoints and platform subnets always denied; fail-closed without policy; policy SHA-256 in job/evidence; policy change between queue and execution blocks the job |
| Celery | JSON-only, remote control and events disabled, validated task IDs (type and bigint range), atomic claim |
| Subprocesses | Process-group isolation, shared deadline, bounded output, byte-exact evidence parsing, no secrets in child environment |
| Supply chain | Digest-pinned images, pinned Debian packages, hash-locked Python dependencies, SHA-pinned Actions, separate runtime/test images, build manifest, measured file-tree reproducibility |
| CI | Runtime content check, Celery/Redis e2e, SSH fixture integration, full lab in the runtime image, `QA_BROKER_URL` fix for the Django step |

## Breaking changes

* `pq_signing.verify(..., *, accepted_policies=frozenset(...))`, `Registry.verify(..., *, accepted_policies=...)`,
  `evidence_bundle.verify(..., *, allow_legacy=True)`; CLI: `evidence_bundle.py verify ... --allow-legacy`,
  `pq_signing.py verify ... [--accept POLICY]` (default `dual-v1`).
* Timing fields renamed to `subprocess_wall_ms`.
* Remote TLS/SSH authorizations created before 0.18.1 require re-authorization.
* Remote scanning requires `QA_NETWORK_POLICY` pointing at a valid policy file.
  Compose does not wire this yet (v0.18.2); until then remote scanning is
  disabled after deployment (fail-closed). Lab modes are unaffected.
* Scanner TLS reports include `sni`; SSH reports include `host_key_status`;
  command output includes `output_utf8_valid`.

## Database migrations

| Migration | Effect | Reversible |
|---|---|---|
| 0009 | Adds private-approval and re-authorization columns to `scans_authorization` | Yes (drops the columns) |
| 0010 | Flags remote TLS/SSH authorizations with pre-0.18.1 snapshots; changes no snapshot, job or evidence; grants nothing | Reverse is a no-op |
| 0011 | Replaces `private_network_target` with `private_network_target_sha256` | Yes (old column comes back empty) |

Django drops the database default after adding a NOT NULL column. **0.18.0 code
cannot insert authorizations into a 0.18.1 schema.** Rolling back code therefore
requires rolling back the schema first (see Rollback).

Expected effect on the current production data (checked read-only): one lab
authorization (revoked, expired), no remote assets, no remote authorizations, no
queued or running jobs. 0010 flags nothing.

## Deployment and rollback

See `docs/DEPLOY-0.18.1.md`. It keeps the `quantumagility-selfhost` project,
`.env.selfhost`, the HTTPS overlay, the running `QA_TLS_HOST`/`QA_TLS_PORT` and all
persistent volumes; it keeps remote scanning off (scanner removed, `remote-scanner`
profile, `QA_ACTIVE_SCANNER=0`, no network policy mounted) through deployment and
rollback, and lists the data a schema rollback drops.

## Verification performed on RC1

| Check | Result |
|---|---|
| Release build from `git archive` of the RC1 commit, `--no-cache` | manifest commit and source tree digest (147 files) match; untracked-file negative control detected |
| Runtime image content check (incl. root-owned read-only `/app`, `pip check`) | pass |
| Read-only root filesystem + noexec `/tmp` (migrate, gunicorn + static, lab, key drill, Celery worker) | pass |
| Unit tests (test image) | 188 (4 skipped: sshd-only) |
| Django tests (temporary PostgreSQL) | 90 |
| SSH fixture integration (OpenSSH 10.0) | 4 |
| Celery/Redis e2e (runtime image, read-only) | pass |
| Full lab pipeline (runtime image) | wire 6, cross 6, validation 9, lifecycle 10 |
| Production v0.13 and v0.14 bundles (read-only) | cryptographic results identical to 0.18.0 |
| Strict JSON compatibility of existing reports | 31/31 |
| File-tree reproducibility (two `--no-cache` builds from the archive) | 9 042 files identical; image IDs differ |
| Migration/rollback rehearsal (0.18.0 image ↔ 0.18.1, synthetic PostgreSQL) | pass; no rows lost; evidence verifies with 0.18.0 code |
| 0.18.0 image with 0.18.1 compose web command | login and static files served |

### GitHub Actions (private branch)

Run `47631944934` (workflow_dispatch, run #10) on commit
`7f474bb8b33418ac6808c859f476b65d7862c9b3`, self-hosted runner
`quantumagility-ci-01`, other project's runner paused for the run:
**success**, 13/13 steps, 3 min 1 s.

| Step | Result |
|---|---|
| Build test and runtime images (`SOURCE_COMMIT` = run SHA) | pass; runtime manifest commit `7f474bb8b334`, Python 3.13.5, OpenSSL 3.5.10, lock `fd559ea3900e` |
| Runtime image content check | pass |
| Read-only root filesystem check | pass (validation 9/0/0, key lifecycle drill, Celery worker) |
| Test key usage check | pass (0 violations) |
| Unit tests | 188 run, 4 skipped (sshd-only), 0 failures |
| SSH fixture integration | 4 run, 0 failures |
| Celery and Redis security integration | pass (pickle refused, invalid job ids dropped, remote control ignored, password not logged) |
| PostgreSQL integration tests | 90 run, 0 failures |
| Full laboratory validation + outcome check | pass (no FAIL/INCONCLUSIVE in wire, cross, validation; fire drill and lifecycle passed; all signatures verified) |
| Cleanup | images removed; see finding below |

Findings from the CI run (neither changes a test result):

* The cleanup removes containers with `docker rm -f` without `-v`, so the
  anonymous volumes of the `postgres` and `redis` images survive (three per run,
  synthetic data only). They were removed by hand after run `47631944934`; the
  fix is a separate commit that needs its own CI run.
* `README.md` on `main` (since `abf7bc8`) contained a real private address in
  the HTTPS example; replaced by a placeholder. The value remains in Git
  history and must be removed from history before the repository is made public.

## Release blockers

None open. Fixed in RC1: stale-PID `killpg` paths and unreaped children in
`boundedproc`; writable runtime source/manifest; missing source provenance check;
scanner restartable by `docker compose up -d`; remote admission only implicitly
closed; review overwriting the migration's legacy reason.

## Accepted risks for 0.18.1 (scanner off)

1. No kernel-level egress enforcement. Accepted only because the scanner is
   removed and remote admission is off.
2. Scanner worker would hold DB/Redis credentials and have egress (not running).
3. Redis password on the command line; one Redis user for all services.
4. Early task acknowledgement: a crashed worker leaves a job `running`.
5. `pkeyutl` reports mismatch and internal error with one message (narrowed by
   pre-checks).
6. Signatures cover a re-serialized manifest; no capture-time signing or trusted
   timestamps.
7. Key registry JSON is writable by the service user.
8. Debian pins depend on mirrors; superseded versions stop the build.
9. A process that calls `setsid()` escapes process-group cleanup (container is the
   outer boundary).
10. Build manifest is unsigned; the shared build host keeps BuildKit cache.
11. Self-hosted CI runner shares a Docker daemon with another project (private
    repository; mitigated by the run procedure).
12. Production compose does not yet set `read_only: true` (tested, not enabled).
13. A deployment-specific private address remains in Git history of `main`
    (private repository; history rewrite required before publication).

## Deferred

* **v0.18.2**: nftables enforcement with startup gate; worker/probe split;
  separate Redis per queue with ACL files; `QA_NETWORK_POLICY` wiring and pinned
  subnets; `read_only`/tmpfs in compose; re-enabling remote scanning.
* **v0.18.3**: orphan job reconciliation and acknowledgement strategy; CI runner
  isolation; decommission stale development services.
* **v0.19+**: OpenSSL EVP API instead of `pkeyutl`; private-key snapshots;
  DSSE/in-toto evidence with capture-time signing; signed build provenance;
  Debian snapshot builds; byte-for-byte image reproducibility.
