# Deploying and rolling back 0.18.2

Status: **procedure only; not executed. Requires separate approval, including the
production network recreation below.** Host-specific values are read from the
running deployment and never written to this repository, logs or the terminal.

Use the common shell setup, invariants and helper functions of
`docs/DEPLOY-0.18.1.md` (`$DC` with both compose files, `$BACKUP`, `active_jobs`,
`row_counts`, `restore_check`, `scanner_off`, `no_scanner_container`,
`tls_fingerprint`), with these 0.18.2 differences:

* `redis_backlog` is replaced by `tools/broker_upgrade_check.py`
  (`docs/upgrade-0.18.2.md`, "Pending-work check");
* the configuration is additionally checked with
  `$DC --profile remote-scanner config --format json | python3 tools/check_broker_isolation.py`
  (the profile is used **only** for this check, never for `up`);
* `secrets/` (git-ignored, mode 0700) must exist and pass
  `python3 tools/redis_secrets.py --verify secrets`.

## What this deployment changes

| Area | Change | Production impact |
|---|---|---|
| Broker | ACL-protected lab Redis, per-identity secret files, new volume `redis-lab` | see `docs/upgrade-0.18.2.md`; old `redis` volume kept for rollback |
| Networks | Pinned bridges/subnets: `qa-backend0` 10.250.10.0/24 (internal), `qa-front0` 10.250.11.0/24; `qa-scan0` only in the profile | **network recreation**: the running 0.18.1 networks (auto-assigned subnets, plus the unused `scanner_egress`) are removed by `down` and recreated by `up`; containers are recreated, volumes are kept |
| HTTPS | Caddy pinned at 10.250.11.2, web at 10.250.11.3; Django trusts forwarding metadata only from `QA_TRUSTED_PROXY_IPS`; Gunicorn trusts no forwarder | proxy and web recreated; Caddy data/config volumes kept (certificate preserved) |
| Remote scanning | `scanner`, `probe`, `probe-net`, `redis-scanner` only in the `remote-scanner` profile; `QA_ACTIVE_SCANNER` hard-coded `"0"` | stays **off**; the kernel egress helper and `qa-firewall` units are **not** installed or enabled by this deployment (separate approval, `docs/network-enforcement.md` §7–8) |
| Schema | none (head `scans 0011`) | no migration, no schema rollback |

The pinned subnets were chosen by the collision analysis in
`docs/network-enforcement.md` §6; re-check `ip route` and `docker network ls`
on the day (read-only) — any overlap stops the deployment.

## Before the window (no downtime)

1. Build from the clean release commit in a separate worktree:
   `tools/release_build.sh <release-commit> quantumagility:0.18.2` (clean
   `git archive` context, `--no-cache`, manifest commit/tree/file-count check,
   runtime content check incl. Gunicorn forwarder trust).
2. Read-only preflight into `$BACKUP/preflight.txt` as in 0.18.1, plus
   `docker network ls` / `docker network inspect` of the project networks and
   `ip -4 route` (collision check), and the 0.18.1 pending-work check.

## Maintenance window

3. Close admission (`$DC stop web`), drain until the 0.18.1 pending-work check
   passes, stop `worker` (`no_scanner_container`). Repeat the pending-work check
   with all producers and consumers stopped; abort if it fails.
4. Back up PostgreSQL (dump, checksum, `pg_restore --list`, `restore_check`)
   and Redis (`SAVE`, archive of the `redis` volume, checksums) — `upgrade-0.18.2.md` step 2.
5. Check out the release commit in the production checkout
   (`git status --porcelain` empty, no `git clean`); generate and verify
   `secrets/`; keep `.env.selfhost` unchanged (`QA_REDIS_PASSWORD` stays for rollback).
6. After checkout, ensure public bind-mounted configs are mode 0644 (not secrets):
   `python3 tools/check_config_permissions.py --fix` on versions providing the helper;
   on v0.18.2 use `chmod 644 Caddyfile deploy/redis/redis.conf`.
   A restrictive checkout umask otherwise prevents capability-free Redis/Caddy from reading them.
   `docker tag quantumagility:0.18.2 quantumagility:selfhost`;
   `scanner_off` and the broker isolation check pass.
7. **Network recreation (needs explicit approval):** `$DC down --remove-orphans`
   — without `-v`; containers and the three 0.18.1 networks are removed, all
   volumes stay. Verify the volume list and `CreatedAt` values are unchanged.
8. `$DC up -d --no-build db redis proxy`; wait for `db` and `redis` healthy
   (`redis` answers `NOAUTH` to an unauthenticated `PING`); `$DC run --rm --no-deps init`
   (migrate is a no-op; `init` has no broker identity); `$DC up -d --no-build`
   (web, worker; never the profile); `no_scanner_container`.

## Verification

* As in 0.18.1: `QA_ACTIVE_SCANNER` → `False`, manifest shows the release
  commit, volumes unchanged, `tls_fingerprint` unchanged, HTTPS login with OTP,
  evidence page (v0.13 legacy, v0.14 `dual-v1`, PQ signature verified), one lab
  job completes.
* Broker: `$DC logs redis | grep -c CRITICAL` → 0; 0.18.2 pending-work check
  (worker identity) passes after the lab job; no broker password in
  `docker inspect` of web/worker/redis (`Config.Cmd`, `Config.Env`, `Healthcheck`).
* Networks: `qa-backend0` internal 10.250.10.0/24, `qa-front0` 10.250.11.0/24,
  Caddy 10.250.11.2, web 10.250.11.3, no published web port.
* Proxy: an HTTPS request with spoofed `X-Forwarded-For` is logged with the real
  client address (audit/Axes), plain HTTP redirects.

## Rollback

1. `$DC stop web`; 0.18.2 pending-work check passes; `$DC stop worker`; repeat the check
   with all producers and consumers stopped, then stop redis only if it passes.
2. Check out `v0.18.1`; `docker tag quantumagility:0.18.1 quantumagility:selfhost`;
   `scanner_off` with the 0.18.1 files.
3. `$DC down --remove-orphans` (no `-v`): removes the 0.18.2 containers and
   pinned networks; the 0.18.1 `up` recreates its own networks.
4. `$DC up -d --no-build db redis proxy`, then `$DC up -d --no-build`:
   the 0.18.1 broker starts on the untouched `redis` volume with the original
   `QA_REDIS_PASSWORD`. No schema step (same head).
5. Verify as after the 0.18.1 deployment. `redis-lab`, `redis-scanner` and
   `secrets/` remain (no work in them after a drained rollback); deleting them is
   a separate decision.

Rehearsed (synthetic): broker upgrade and rollback
(`tools/rehearse_broker_upgrade.sh`, 42/42). The network recreation and the
HTTPS overlay were exercised only in disposable test networks
(`tools/ci_proxy_integration.sh`), not on the production host.
