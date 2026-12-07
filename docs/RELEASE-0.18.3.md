# QuantumAgility 0.18.3 — release candidate validation

Status: candidate, not deployed or tagged. Production remains 0.18.2 with remote scanner disabled.

Validated source: 32f3021422f82235604200c5cf847fc8ee152c3b.
GitHub Actions: https://github.com/Abktya/quantum_agility/actions/runs/47861287099 (success, 21 steps).

## Changes
- Atomic job ownership, database-clock leases, heartbeat, execution deadlines and orphan quarantine.
- Cooperative cancellation through subprocess and probe IPC; bounded database waits.
- Bounded lab publish retries and local worker health signals.
- Durable grant cleanup journal, scoped conntrack deletion and release acknowledgement fencing.
- Public configuration permission guard and expanded real integration regressions.

## Validation
- Unit: 322 passed, four SSH fixture tests skipped in base image; all four passed in dedicated SSH image.
- PostgreSQL: 119 passed; probe integration: 62; broker isolation: 144; broker upgrade rehearsal: 46.
- Full laboratory: wire 6, cross 6, validation 9; legacy and dual evidence verification passed.
- Real kernel: 12 controls passed on exact validated source, including same-destination isolation and three release SIGKILL points.
- CI database deadline, worker deadline and worker outage tests passed on validated source.
- Direct 0.18.2 upgrade/rollback and independent logical backup restore passed using earlier 0.18.3 runtime; rerun against final runtime required before deployment.

## Operational constraints
Drain queued, running, unacked and orphaned work before changing versions. Preserve database, broker volumes, secrets and Caddy CA. Keep scanner disabled. Rollback to scans migration 0011 removes lease, deadline, retry and worker health metadata; never reverse with active work. Verify backup restoration before deployment.

## Remaining review limitations
No external independent audit claimed. Same-destination stream survival is tested, not a complete source-specific conntrack inventory. Policy changes and malformed state require further review; do not enable production remote scanning. Final production image build and deployment approval remain outstanding.
