# QuantumAgility 0.18.1 — release candidate

Status: **release candidate, not deployed.** Branch `hardening/v0.18.1`.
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

## Deployment plan

1. **Pause remote scanning** (separate, approved operation): confirm no job is
   `queued`/`running`; stop the scanner service. Deploying 0.18.1 without a policy
   file also makes the launch view reject remote jobs, so a queued remote job
   cannot block lab launches.
2. **Back up**: `pg_dump` of the database, copy of `assurance-local/` and
   `reports/`; tag the current image as `quantumagility:0.18.0`.
3. **Build**: `QA_SOURCE_COMMIT=<commit> docker compose -f compose.selfhost.yaml build`
   (target `runtime`); run `tools/check_runtime_image.sh quantumagility:selfhost`.
4. **Migrate**: the `init` service runs `migrate` and `register_methods`.
5. **Review**: `python manage.py review_authorizations --dry-run`, then without
   `--dry-run`.
6. **Start** web and lab worker. Leave the scanner stopped until v0.18.2 network
   enforcement and the policy file are in place.
7. **Verify**: dashboard login with OTP; assurance evidence page shows the v0.13
   bundle labelled legacy and the v0.14 bundle as `dual-v1` with
   `pq_signature_verified: true`; one lab job (`validation`) completes;
   `/app/BUILD-MANIFEST.json` shows the deployed commit.

## Rollback plan

* **Before migrations ran**: re-tag `quantumagility:0.18.0` as
  `quantumagility:selfhost` and recreate the services.
* **After migrations ran (no new approvals worth keeping)**:
  1. With the 0.18.1 image still deployed:
     `python manage.py migrate scans 0008_asset_port_asset_protocol_asset_server_name_and_more`
     (drops the 0.18.1 columns; private approvals and flags are lost; snapshots,
     jobs and evidence are unchanged).
  2. Re-tag and recreate with `quantumagility:0.18.0`.
* **If the schema rollback fails**: stop services, restore the `pg_dump` taken in
  step 2 of the deployment plan, start `quantumagility:0.18.0`.
* Evidence bundles and `assurance-local/` are not modified by this release; no
  rollback is needed for them.

## Verification performed on the release candidate

Local CI-equivalent run (`run-tests.sh`), all green:

| Check | Result |
|---|---|
| Runtime image content check | pass |
| Unit tests (test image) | 183 (4 skipped: sshd-only) |
| Django tests (temporary PostgreSQL) | 89 |
| SSH fixture integration (OpenSSH 10.0) | 4 |
| Celery/Redis e2e (runtime image) | pass |
| Full lab pipeline (runtime image) | wire 6, cross 6, validation 9, lifecycle 10 |
| Production v0.13 and v0.14 bundles (read-only) | cryptographic results identical to 0.18.0 |
| Strict JSON compatibility of existing reports | 31/31 |
| File-tree reproducibility (two `--no-cache` builds) | identical; image IDs differ |

Not yet verified: the GitHub-hosted CI run of this branch (no push yet).

## Remaining risks

1. **No kernel-level egress enforcement** (v0.18.2). The scanner container can
   reach host services, LAN, VPN and CI networks if the application is bypassed.
   Mitigation until then: scanner stopped.
2. **Scanner worker holds DB and Redis credentials and has egress** until the
   worker/probe split (v0.18.2).
3. **Redis password on the command line; one Redis user for all services**
   (v0.18.2 design in `docs/celery-redis-security.md`).
4. **Early task acknowledgement**: a crashed worker leaves a job `running` and
   blocks launches (orphan reconciliation in v0.18.3).
5. **Signatures cover a re-serialized manifest; no capture-time signing or
   trusted timestamps** (Evidence Engine, v0.19–v0.20).
6. **`pkeyutl` shares one failure message for mismatch and internal error**;
   narrowed by pre-checks, removed only by the EVP API move (v0.19).
7. **Key registry JSON file is writable by the service user**.
8. **Debian pins depend on mirrors**; superseded versions break the build until
   updated (intentional) or a snapshot is used.
9. **Self-hosted CI runner shares a Docker daemon with another project**; must be
   isolated before the repository becomes public.
10. **Legacy `Dockerfile.wire/.cross` and the non-container local modes** remain
    for development and are not covered by the runtime image checks.
