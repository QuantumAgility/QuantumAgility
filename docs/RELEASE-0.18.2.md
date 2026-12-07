# QuantumAgility 0.18.2 — production release

Released and deployed 2026-12-07. Exact release commit `d6c237cb35a19edf16596fc312cd90aa40cf58e7`; GitHub CI run [47788155907](https://github.com/Abktya/quantum_agility/actions/runs/47788155907).

Final image `sha256:dc2161f9c6506f6882745b9939ed107f71b0168245dceff36bbac63082abbdd8`; manifest verified, unsigned. Final rollback rehearsal 45/45; mutation controls 35/35 across revisions.

Production backup and PostgreSQL restore passed; old volumes and Caddy CA preserved. Initial startup failed because restrictive checkout umask made Redis and Caddy public configs mode 0600; corrected only those files to 0644. HTTPS restored. Job 3 completed, validation 9/9, stored evidence 3/3, temporary authorization revoked. Legacy and dual signatures verified; OTP login audit verified. Anonymous Redis and cross-queue access denied. Backend forged HTTPS redirected (301); external forged proto returned normal login redirect (302). Spoofed client-IP audit and HTTP job submission not tested. Remote scanner remains off; production kernel enforcement not enabled. Redis overcommit warning remains; no host sysctl changed.

## Summary

Security hardening release. Remote scanning stays **disabled** in production
(`QA_ACTIVE_SCANNER` hard-coded `"0"`, remote services only in the
`remote-scanner` profile, kernel egress components not installed).

| Area | Change |
|---|---|
| Probe split (Commit 1/1b) | Credential-free probe (uid 65533, no capabilities, no Django/Celery/Redis/DB) behind a Unix socket; length-prefixed strict JSON; SO_PEERCRED peer identity; fsynced replay journal; one monotonic deadline; response bound to request context and validated by schema |
| Kernel egress (Commit 2) | Two independent layers: probe-namespace table (`policy drop`, loaded by `probe-net`) and a deny-only host overlay; per-job `ip.port` grants with kernel timeouts, issued by a root helper only for operator-approved targets; no established-connection bypass; DNAT, never-set, host, gateway, Docker and QA subnets refused; kernel gate in the probe; TEST-NET-1 DNS upstream for `probe-net` (embedded DNS could otherwise bypass the host layer); write-ahead grant records with `applied` state (crashed grants are discarded, never revived) |
| Brokers (Commit 3, corrected in 5) | Separate lab and scanner Redis; per-identity ACL users (producer/consumer), `default` off; passwords only in secret files (SHA-256 in ACL files); no password in argv, env, healthcheck, image or Git; JSON-only Celery, remote control/mingle/gossip/heartbeat off; Redis as 999:1000 without capabilities; new lab volume `redis-lab` |
| Trusted proxy (Commit 4, extended in 5) | Explicit `QA_TRUSTED_PROXY_IPS`; forwarding headers stripped unless from the pinned Caddy address; single client IP, exact `https`; Caddy overwrites forwarding headers; Gunicorn trusts no forwarder (`FORWARDED_ALLOW_IPS=""`) |
| Operations (Commit 5) | Pending-work check, broker upgrade/rollback rehearsal, secret-set verification, compose broker-isolation checker, deployment procedure |

## Findings fixed during Commit 5

| Finding | How found | Fix |
|---|---|---|
| Redis 7.4.8 re-checks AOF-replayed `MULTI/EXEC` against `default`; with `default` at `-@all` kombu's transaction writes (unacked ledger, restored messages) were dropped on restart | broker upgrade rehearsal; minimal reproduction | `default` stays `off` without password but carries exactly the replicated write commands/keys; new `redis-lab` volume; restart test in the broker integration (failed before, passes after) |
| Reusing the 0.18.1 `redis` volume under the new ACL rejects old transactions | rehearsal (8 rejected transactions) | fresh lab volume; old volume undeclared, untouched for rollback |
| Redis restart with dropped capabilities failed in the image entrypoint | broker integration restart test | run as 999:1000 with `cap_drop: ALL` |
| Commit 3 secret sets carry the old `default` rule | review | `redis_secrets.py --verify` (rules + hash correspondence), run by `setup-selfhost.sh` |
| Gunicorn trusted loopback forwarders → `wsgi.url_scheme=https` from a spoofed header inside the web container | Commit 4 review item, reproduced (200 instead of 301) | `FORWARDED_ALLOW_IPS=""` in the runtime image; integration and image checks |
| Crashed (saved, not applied) grant re-added by a table reinstall | Commit 2 edge case | `applied` state; discarded on the next pass |
| `publish_remote` lacked the int64 upper bound of the task | Commit 3 review item | same range as `execute_job` |
| Compose checker did not tie secret targets to `*_FILE` paths or check Redis mounts | Commit 3 review item | coherence, mount, volume and hardening checks |

## Independent RC2 review

Secret verification now uses non-following, non-blocking file opens, validates
the opened descriptor, rejects oversized/non-ASCII files and reused credentials.
The broker drain check counts both the unacked hash and index, and requires a
second check after all producers and consumers stop. The consumer ACL adds HLEN.
Fresh secret sets are required if an earlier candidate's ACL is incompatible.
The rehearsal includes orphan-hash refusal and final stopped-worker drain.

## Breaking / operational changes

* Broker credentials: `secrets/` (generated by `tools/redis_secrets.py`) replaces
  `QA_REDIS_PASSWORD` (kept only for rollback). Applications read
  `QA_BROKER_URL_FILE` / `QA_SCANNER_BROKER_URL_FILE`; `QA_BROKER_URL` remains for
  development/CI; `init` runs with `QA_BROKER_DISABLED=1`.
* New lab broker volume `redis-lab`; queued 0.18.1 messages are never migrated
  (drain first).
* Pinned networks (`qa-backend0` 10.250.10.0/24, `qa-front0` 10.250.11.0/24,
  `qa-scan0` 10.250.12.0/28): deployment recreates the project networks.
* HTTPS mode requires `QA_TRUSTED_PROXY_IPS` (set in `compose.https.yaml`).
* No database migration (head `scans 0011`).

Procedures: `docs/DEPLOY-0.18.2.md`, `docs/upgrade-0.18.2.md`.

## Verification (local, disposable; not production)

Component and integration tests from a clean `git archive` of `ba5af1e`
(the RC commit differs only in `docs/`; see "Validity"):

| Suite | Result |
|---|---|
| Builds (test, runtime, ssh, probe), runtime content (incl. Gunicorn forwarder trust), read-only rootfs, test-key usage | PASS |
| Unit (`tests/`) | 318 run (314 passed, 4 skipped; the SSH fixture tests run separately) |
| Django/PostgreSQL (`scans`) | 98 OK |
| SSH fixture | 4 OK |
| Probe integration | 62/62 |
| Celery serializer e2e | PASS |
| Broker isolation (real Redis, PostgreSQL, Celery workers; incl. restart persistence) | 144/144 |
| Trusted proxy (real Caddy TLS; incl. loopback spoof) | 11 checks, ALL_PROXY_PASS |
| Broker upgrade/rollback rehearsal (real 0.18.1 broker and worker) | 44/44 |
| Full lab (wire/cross/validation, fire drill, key lifecycle, signatures) | wire 6, cross 6, validation 9 PASS; 0 FAIL/INCONCLUSIVE; fire drill, key lifecycle and all signatures pass |
| Evidence v0.13/v0.14 against the 0.18.1 production result | identical |
| Mutation tests | 33/33 killed at RC1 (one survivor found and fixed: `redis-scanner` in the default configuration) |

Isolated VM `qa-fwlab-01` (privileged firewall tests only there), commit
`e27e7ab` (later commits also change broker checks, secret verification and tests; kernel code unchanged): preflight 0 failures, nft syntax
15/15, **37/37**: T1–T30 (incl. T2b, real reboot T9 and T28r), T31 helper
timeout, E1–E4 integrated authorized remote scan (real producer → ACL scanner
broker → production runtime worker → helper → both kernel layers → probe →
evidence) and its negative controls. Earlier VM runs: 32/32 at `43d068b` and at
`2df2c1c`.

### Validity

The tested tree and the RC tree differ only in documentation:
`git diff --quiet ba5af1e <rc-commit> -- . ':(exclude)docs' ':(exclude)README.md'`.
No GitHub Actions run exists for this branch state yet (push not approved).

## Residual risks and untested scenarios

* VM results are not production kernel verification; the production host
  firewall, helper and units are untouched and not installed.
* Boot window: refusal before both layers are verified is covered only
  indirectly (T25, T28), not timed during a boot.
* A helper killed after a grant is applied but before its ack leaves the
  element until its TTL (≤ 180 s) for an operator-approved target (T31).
* Embedded DNS still answers the probe's own network names with only the host
  layer (nothing leaves the namespace).
* Broker traffic is plaintext inside the internal backend; host root and Docker
  administrators are trusted; early-ack orphan recovery is v0.18.3.
* Trusted proxy identity is network-address based (no mTLS); the production OTP
  flow and complete Axes lockout responses were not exercised; the proxy test uses
  a test-only WSGI endpoint; `QA_TRUSTED_PROXY_IPS` accepts scoped IPv6 syntax
  (use the pinned IPv4 address only).
* Production network recreation, the HTTPS overlay on the production host and the
  real upgrade have not been executed.
* The build manifest is unsigned; no byte-for-byte reproducibility or provenance
  attestation is claimed.
