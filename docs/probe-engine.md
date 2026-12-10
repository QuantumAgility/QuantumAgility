# Credential-free probe (v0.18.2 development)

Status: **not wired into production.** Remote acceptance is hard-disabled in
`compose.selfhost.yaml` (`QA_ACTIVE_SCANNER: "0"`; the `remote-scanner` profile
only prints a message and exits; no egress network). Enabling remote scanning
requires the kernel enforcement of `docs/network-enforcement.md` and a separate
approval. `compose.probe-test.yaml` is a wiring example for isolated testing,
never a production overlay.

## Split

| Component | Has | Does not have |
|---|---|---|
| worker (Celery) | database, broker, authorization logic, network policy | network egress for scanning, `openssl`/`ssh` scans |
| probe | `openssl`, `ssh`, network policy file (read-only), replay journal | Django, broker client, database, secrets, worker credentials |

The worker validates the authorization, target snapshot, private approval and
policy, then sends one fixed request over a Unix socket. The probe re-validates
policy digest, canonical IPv4 address, port, SNI and the pinned SSH key before
connecting.

## Identities and socket

| Identity | UID:GID | Notes |
|---|---|---|
| probe | `65533:65532` | `qa-probe`, passwd entry required by OpenSSH; no login shell |
| socket group | `65532` | only the worker gets it, as a supplementary group |
| worker | `65531` (+ group `65532`) | the only peer UID the probe accepts |
| web / init | `65534` | rejected by the probe even if it could reach the socket |

* Socket directory `/run/qa-probe`: `0750`, owner `65533:65532`. The probe refuses
  to start otherwise (also if group- or world-writable).
* Socket `probe.sock`: `0660`, created by the probe. A stale socket owned by the
  probe is replaced at start; a symlink, regular file or foreign-owned socket
  stops the start and is left untouched.
* Worker mounts the directory **read-only**. Before connecting it checks with
  `lstat` that directory and socket belong to the probe UID and the directory is
  not group/world-writable; after connecting it checks `SO_PEERCRED` = `65533`.
  The probe checks `SO_PEERCRED` = `65531` and sends nothing to other peers.
* Root inside a container that mounts the socket bypasses file permissions but is
  still rejected by `SO_PEERCRED`. Root on the host is out of scope.

## Protocol

Length-prefixed (4-byte big-endian) strict JSON, UTF-8 only: duplicate keys,
NaN/Infinity, invalid UTF-8 and over-deep/over-long values are rejected.
Request ≤ 16 KiB, response ≤ 8 MiB. Request fields are fixed (`job_id`, `mode`,
`ip`, `port`, `server_name`, `ssh_host_key`, `ssh_host_key_sha256`,
`policy_sha256`, `allow_private`); there is no path, command or argument input.

Response is either

* `{"job_id", "context", "report"}` — `context` echoes the request binding
  (job id, mode, ip, port, SNI, SSH fingerprint, policy digest, private flag);
  `report` is the scanner evidence format (`version`, `timestamp`,
  `mode`, `target`, `port`, `execution_context`, `network_policy`, `result`), or
* `{"job_id", "error"}` with a fixed code (`invalid_frame`, `invalid_request`,
  `policy_unavailable`, `policy_mismatch`, `target_denied`, `replayed_job`,
  `replay_capacity`, `replay_journal_error`, `probe_internal`). No free text or
  remote diagnostics cross the boundary or reach the logs.

The worker accepts a report only if the context matches byte-for-byte (canonical
JSON, types preserved), the policy schema/digest and address class match its own
decision, `kernel_enforcement` is `not_verified`, the timestamp is UTC, and the
nested TLS/SSH result matches the scanner schema (fixed keys, group order,
derived lists and readiness consistent with group statuses, SSH host-key
consistency). Any deviation fails the job.

**This is not an attestation.** The context and report are the probe's own
statements. Validation protects against mix-ups, bugs and malformed output; a
compromised probe can still fabricate a well-formed report. Evidence keeps
`kernel_enforcement: not_verified`.

## Replay and execution

* Durable replay journal `/var/lib/qa-probe/replay.journal` (directory `0700`,
  file `0600`, owner probe): the job id is appended and `fsync`ed **before** the
  scan starts, so a restart does not reopen it. Corrupt journal, partial line,
  symlink or wrong owner/mode stop the start. Capacity 1,000,000 ids, then
  `replay_capacity` (fail-closed; the operator rotates the journal while the
  probe is stopped). Rejected requests (bad frame, policy mismatch, denied
  target) do not consume the id.
* After a database restore job ids can repeat: new jobs then fail with
  `replayed_job` until the journal is deliberately rotated.
* The database atomic job claim remains the primary duplicate protection; the
  journal is defence in depth against a worker that resubmits a job id.
* One monotonic deadline (`PROBE_BUDGET_SECONDS` = 120 s; tests may only shorten
  it) bounds the whole execution: every `openssl`/`ssh`/`x509` call gets the
  remaining time, and once it is spent no further command starts (evidence marks
  `probe deadline exceeded`). The worker waits 140 s.
* A request whose worker has already disconnected (e.g. after its own timeout
  while queued) is not executed and does not consume the job id.
* Subprocesses run in their own process group and are killed with it. A process
  that calls `setsid()` escapes the group; the container (`pids_limit`, read-only
  root, no capabilities) is the outer boundary.

## Remaining limits

* The probe trusts the worker's private-approval flag (it has no database). A
  compromised worker can request any target the policy file allows, including
  approved private ranges. Kernel enforcement must restrict destinations
  independently.
* The probe is single-threaded: one scan at a time; a slow client can hold it for
  at most the 5 s request timeout.
* Docker internal networks used in the fixture are not proof of host-level
  isolation.
* Production wiring (worker UID `65531`, socket volume, policy file mount,
  probe-net namespace, pinned networks) is prepared in `compose.selfhost.yaml`
  under the `remote-scanner` profile only, with `QA_ACTIVE_SCANNER: "0"`. It is
  not deployed; kernel enforcement and its tests are in
  `docs/network-enforcement.md`.
* Kernel gate: before claiming a job id the probe requires the probe-net marker
  for its own namespace and a fresh helper status (`kernel_gate` otherwise).
  This is a health check; enforcement is in the kernel.

## Tests

* `tests/test_probe.py`: request/response schema, context mutations, error codes,
  replay journal (duplicate, restart, capacity, corruption, unsafe paths), socket
  path checks, bad frames, timeouts, departed worker, shared deadline.
* `tools/probe_integration.sh <test-image> <probe-image> <sshd-image>`: real
  TLS and SSH handshakes over IPC in an isolated fixture, wrong host key, policy
  mismatch, malformed/duplicate/invalid-UTF-8/oversized frames, IPC and
  subprocess timeouts with cleanup, unauthorized peers (web-like UID, socket
  group without worker UID, root), read-only worker mount, duplicate/concurrent/
  post-restart replay, socket symlink/mode/replacement, credentials and packages
  in the probe image, network attachment, and the production compose effective
  configuration.

## Worker kernel observations

Successful managed jobs additionally record `kernel_egress` in stored evidence, only after matching root-helper grant and release acknowledgements. This records the operation ID, exact endpoint and grant expiry; it is not continuous kernel attestation. The probe policy record remains `not_verified`. Operation IDs are independent random 63-bit values, not database primary keys. Both replay journals remain fail-closed; a random collision is rejected, never retried automatically.
