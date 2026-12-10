# Kernel network enforcement (v0.18.2, commit 2)

Status: implemented and exercised in an isolated VM. Remote scanning is disabled by default and requires explicit operator opt-in. The probe policy record retains `kernel_enforcement: not_verified` because it is not an attestation. Stored managed evidence separately records matching root-helper grant and release acknowledgements in `kernel_egress`; this does not claim continuous enforcement or certify a deployment. Real deployment addresses are never stored in this repository.

## 1. Threat model

| Actor | Can | Must not be able to |
|---|---|---|
| Compromised **probe** (RCE in openssl/ssh parsing, scanner bug) | open TCP connections from its namespace; send bytes over the IPC socket | reach any destination that is not a currently granted `IPv4:TCP-port`; reach the host, other containers, LAN, VPN, metadata, DNS; change firewall rules; read credentials |
| Compromised **scanner worker** (DB/broker credentials) | write job egress requests; call the probe | open kernel egress for a target the operator has not approved; extend a grant; replay an old grant; reach the internet itself |
| Compromised **web** | create authorizations/jobs in the database | anything above (the database is not the kernel trust anchor) |
| Remote **target server** | answer with crafted TLS/SSH data | make the probe connect elsewhere (no redirects followed, no DNS) |
| **Operator mistake / host events** (nftables reload, Docker restart, reboot, table deleted) | remove the host table | open a window in which the probe reaches unauthorized targets |
| Out of scope | root on the host, kernel exploits, Docker daemon compromise | — |

Trust anchors: host root (policy file, operator approvals, helper code) and the
kernel. The application database is *not* a kernel trust anchor.

## 2. Architecture

```
          internal backend (qa-backend0, no egress, host INPUT dropped)
 web ─┬─ db, redis
      └─ scanner-worker (uid 65531) ── Unix socket (ro mount) ──┐
             │ job egress request (spool, worker-owned dir)      │
             ▼                                                   │
   root helper (host, systemd timer + path unit)                 │
   operator approvals + host state → nft elements (timeout)      │
             │ nsenter (host root only)                          │
             ▼                                                   ▼
  host table inet quantumagility        probe-net netns: inet qa_netns (policy drop)
  (deny-only overlay on qa-scan0)  ◄──  probe-net (NET_ADMIN only) + probe (uid 65533, no caps)
                                         └─ qa-scan0 (10.250.12.0/28), probe is the only member
```

### Two independent kernel layers

1. **Probe namespace (`inet qa_netns`)** — `policy drop` on output, input and
   forward. The only accepts are exact `ip daddr . tcp dport @allow` (output) and
   `ct direction reply ip saddr . tcp sport @allow` (input). Loopback is dropped
   too, so Docker's embedded DNS (`127.0.0.11`, implemented inside the namespace)
   is unreachable. The namespace is owned by `probe-net`, which has only
   `CAP_NET_ADMIN`, loads the table on every start, verifies it and only then
   writes a ready marker carrying its namespace identity. The probe joins with
   `network_mode: service:probe-net` and **no capabilities**, so it cannot list or
   change these rules. A fresh namespace (container recreated) gets the table
   before the marker exists; if `probe-net` goes away its veth goes with it and
   the probe has no network at all.
2. **Host table (`inet quantumagility`)** — deny-only overlay, because Docker and
   ufw use iptables-legacy: an `accept` in our nftables table would not exempt a
   packet from their chains, while every `drop` here is final. Scoped to
   `qa-scan0`/`qa-backend0`; all other traffic is untouched. Rules (in order):
   input from QA bridges → drop; scan egress: non-IPv4 / non-TCP / DNAT'ed / wrong
   source → drop; never-set (pre- and post-DNAT) → drop; not in allow-list (pre-
   and post-DNAT) → drop. Replies: only `ct direction reply`, not from the
   never-set, only from an allowed `ip . sport`. Backend: no egress, nothing routed
   in.

Either layer alone keeps the probe at default-deny (for DNS this requires the
non-loopback `dns` upstream of §5, measured in T23); deleting the host table
(nftables reload, operator error) leaves the namespace layer intact; losing the
namespace layer requires compromising `probe-net` (not the probe).

### No established-connection bypass

Both layers check **every packet**, including established flows, against the
allow-list. When an element expires (kernel timeout) or is deleted (revocation,
release), the next packet of the existing connection is dropped. The helper also
deletes the matching conntrack entries (`conntrack -D -p tcp -d IP --dport PORT`,
host and namespace) — never a global flush.

## 3. Authorization trust boundary

A kernel element `IPv4 . TCP port` is added only when **all** hold:

1. **Operator approval** on the host: `qa_egress_helper.py approve --ip --port
   --days --reference --approver` (root) writes
   `/etc/quantumagility/egress-approvals.json` (root-owned). Lifetime ≤
   `max_approval_days` (≤ 30). The application cannot write this file.
2. **Job request** from the worker: `requests/<job_id>-grant.json` in a
   worker-owned 0700 spool directory; strict JSON, ≤ 1 KiB, fixed fields,
   `requested_at` within 60 s (5 s skew), random 128-bit nonce. The job id is
   journaled **before** any decision (root-owned, fsynced): a replay is refused
   even after a helper restart.
3. **Current host state**: target not in the never-set (special ranges, metadata,
   loopback, multicast, reserved, CGNAT, TEST-NETs), not in `protected_networks`,
   not a QA subnet, not a host address or route gateway, not in any current Docker
   subnet, route lookup `unicast` via an uplink interface; RFC 1918 targets only in
   `private_target_networks`, never a network/broadcast address; `qa-scan0` has
   exactly one member.

Grant lifetime = `min(job_ttl_seconds (≤ 180), approval remaining)`, enforced as
the element timeout in **both** layers. The worker asks for an early release
after the job. Revocation (`revoke --id`) deletes the elements and the flows'
conntrack entries immediately. Helper crash, timeout or invalid input never adds
access: elements expire on their own.

The worker's request alone never opens anything; a compromised worker can at most
use already-approved `ip:port` pairs for ≤ 180 s per job id, each job id once.

### Partial failure between the two layers

A grant is added to the namespace layer, then to the host layer; if the second
add fails, the first is removed. Independently of that rollback, **every
reconcile pass** reads both allow-sets from the kernel and deletes every element
that is not backed by an active grant (failed rollback, crash between the kernel
change and the state write, manual insertion, revocation where one delete
failed). If a set cannot be read or a leftover cannot be deleted, no new request
is granted in that pass and the helper reports failure; the pass is retried every
5 s. Kernel timeouts (≤ 180 s) bound every element regardless of the helper.
Invariant after each pass: each layer's allow-set ⊆ active grants.

The grant record is written (fsynced, atomic rename) **before** either element
is added (write-ahead). Lab T20 killed the helper with SIGKILL at several points
of a grant: before this change an element could exist in both layers with no
saved grant and no ack until the next pass (≤ 5 s, bounded by the TTL); now the
invariant also holds at every instant of a pass. A crash between the write and
the kernel change leaves only an element-less record that expires; the worker
never received an ack for it.

### Operator approvals are outside the worker's reach

* Approvals live in `/etc/quantumagility/egress-approvals.json`, written only by
  the root helper (`approve`/`revoke`); the file and every parent directory must
  be root-owned and not group/world-writable or the helper refuses it.
* If the approvals file (or the policy) becomes untrusted or unreadable, the
  helper flushes both allow-sets, clears all grants and exits non-zero.
* No container mounts `/etc/quantumagility`, `/var/lib/qa-egress`, the helper
  code, the Docker socket or the helper lock; the worker's only writable host
  path is its own request spool, acks are read-only, and only the probe sees the
  helper status (read-only). `tools/check_egress_trust_boundary.py` checks this
  on the effective compose configuration (with a negative control in
  `tools/probe_integration.sh`).

### Helper hardening

* Root-owned code location (`/usr/local/lib/quantumagility-egress`); the helper
  refuses to run if its own code or imports are not root-owned and protected.
* Policy and approvals: root-owned, not group/world-writable, every parent
  directory checked, no symlinks, size-bounded, strict JSON, unknown fields
  rejected.
* Spool reads: `O_NOFOLLOW`, `fstat` after open (regular file, owner, `nlink == 1`,
  size), names validated against content; acks written atomically (`O_EXCL` temp
  + rename) into a root-owned directory the worker mounts read-only.
* nft changes are single transactions via stdin (`nft -f -`); tables are rebuilt
  atomically (`table … {}` + `delete table` + definition, never `flush ruleset`);
  every value is re-rendered from `ipaddress`/`int`. No shell anywhere.
* Exclusive `flock`; one reconcile pass per run; failure to install a layer marks
  it unavailable, pending requests are denied and the status file says so.
* Every pass verifies both tables against a baseline digest (structure without
  handles/counters) and reinstalls them if missing or modified (`PartOf=` is not
  relied upon), re-adding still-valid grants with their remaining time.
* Untrusted or unreadable policy: all allow-list elements in both layers are
  flushed (fail-closed) and the helper exits non-zero.

## 4. Probe kernel gate (health check, not enforcement)

Before claiming a job id the probe requires: the namespace marker
(`/run/qa-netns/ready`, root-owned, read-only mount) naming **its own** network
namespace, and a helper status (≤ 30 s old) reporting both tables present.
Otherwise `kernel_gate` (job id not consumed). Enforcement is in the kernel; the
gate only prevents work when the system is visibly not in the expected state.
`QA_PROBE_KERNEL_GATE=fixture-disabled` exists for the isolated fixture only;
any value other than `required`/`fixture-disabled` is refused.

## 5. DNS

The namespace layer drops all loopback and UDP traffic, so the probe can neither
query `127.0.0.11` (Docker embedded DNS) nor any resolver directly; the probe code
never resolves names.

Lab finding (T23, qa-fwlab-01): Docker's embedded DNS listener lives inside the
probe namespace, but when its upstream is the host's loopback resolver
(systemd-resolved, `127.0.0.53`) dockerd forwards the query **from the host
namespace**. With only the host layer present (namespace table lost) a probe
query to `127.0.0.11` therefore reached `127.0.0.53` and would have been
resolved recursively — a DNS exfiltration path the host table cannot see.
Fix: `probe-net` sets `dns: ["192.0.2.1"]` (TEST-NET-1, in the never-set). With
a non-loopback upstream dockerd forwards from the probe namespace, so the query
leaves through `qa-scan0` and the host layer drops it (UDP, never-set); the
namespace layer still drops it at loopback. Measured: before the fix the
forwarded query appeared on `lo` → `127.0.0.53`; after it, only as
`10.250.12.2 → 192.0.2.1:53` on `qa-scan0`, dropped. `tools/check_egress_trust_boundary.py`
fails any configuration where `probe-net` lacks a TEST-NET-1-only `dns` or the
probe does not share the `probe-net` namespace.

## 6. Pinned networks and collision analysis

Read-only analysis on the production host (interfaces, all route tables, every
Docker network, libvirt, LXD, ZeroTier/WireGuard ranges, special-purpose ranges
and Docker's default address pools for future allocations):

| Network | Bridge | Subnet | Result |
|---|---|---|---|
| backend | `qa-backend0` | `10.250.10.0/24` | free |
| frontend | `qa-front0` | `10.250.11.0/24` | free |
| scan | `qa-scan0` | `10.250.12.0/28` (gw `.1`, probe-net `.2`) | free |

Rejected candidates: `172.31.250.0/24`, `192.168.250.0/24` (inside Docker default
pools — a future project could get them), the LXD and ZeroTier ranges (in use).
Pinning backend/frontend recreates those networks at the next deployment; that
recreation is **not approved yet**.

## 7. Deployment wiring

`compose.selfhost.yaml` (profile `remote-scanner`; default `up -d` starts none of
it): scanner-worker uid `65531` + group `65532`, read-only rootfs, backend only,
socket and ack dir read-only, spool dir read-write; probe-net uid 0 with only
`NET_ADMIN`, IPv6 disabled, fixed address; probe uid `65533:65532`, no caps,
read-only, durable replay volume, marker and helper status read-only; resource
limits on all three; bind mounts with `create_host_path: false` (a missing policy
file stops the start instead of becoming a directory). Host side:
`deploy/egress/install.sh` (installs, enables nothing), `deploy/systemd/*`,
`deploy/egress-policy.example.json`.

For operator setup and normal disable instructions, see [Remote Scanner Setup](remote-scanner-setup.md).

## 8. Rollback

Order matters: execution stops first, then the component that opens access, and
the enforcement layer is removed last, so there is never a moment in which the
probe runs while a layer is missing.

1. **Stop execution** (no new jobs reach the probe, no probe traffic):
   `docker compose -p quantumagility-selfhost … --profile remote-scanner stop scanner probe`
   and confirm no job is `queued`/`running`.
2. **Stop the helper** (no new grants; existing grants expire within ≤ 180 s):
   `systemctl disable --now qa-egress-helper.path qa-egress-helper.timer`, then
   wait for `qa-egress-helper.service` to be inactive.
3. **Remove the probe namespace layer**:
   `docker compose … --profile remote-scanner stop probe-net` (the namespace and
   its table disappear with the container).
4. **Remove the host layer last**: `systemctl disable --now qa-firewall.service`,
   then `nft delete table inet quantumagility` (one atomic command; no other
   table is touched).
5. Optional: remove `/etc/quantumagility/egress-approvals.json`.

The default compose (`up -d` without the profile) is unaffected by every step.

## 9. Isolated test plan (disposable VM only)

VM: `tools/vm/qa-fwlab-create.sh` (operator runs it with sudo from a root-owned
copy): Ubuntu 24.04 (signed checksum), 4 vCPU, 8 GB, 40 GB, no GPU, autostart
off, Docker 29.1.3 (repository key fingerprint verified on the host) with
iptables-legacy, ufw and nftables active. Pre-checks: binaries, KVM, disk,
memory, existing domain/disk files; any failure rolls back only what that run
created. The public key is strictly validated and cloud-init is generated as
JSON (no YAML injection). `tools/vm/qa-fwlab-destroy.sh` deletes only a domain
whose title and lab id match the root-owned id file and only its own disks.
`tools/vm/qa-fwlab-preflight.sh` measures the installed versions and the lab
guard inside the VM after cloud-init; kernel tests start only if it passes.

### Lab network risk

The VM is attached to the existing libvirt `default` NAT network, so — like any
NAT guest — it could otherwise open connections to the host's services through
the network gateway, to the LAN, to networks the host routes (VPN) and to the
internet; the other guests on that network are currently shut off, and libvirt
rejects forwarding into other libvirt networks (CI network). The production host
firewall is **not** changed. Instead the VM confines itself: `qa_lab_guard`
(in the VM's `/etc/nftables.conf`, re-loaded atomically by every nftables
reload) has **no generic established/related accept**: on the uplink it accepts
only inbound SSH from the network gateway, the replies of that SSH session and
DHCP; everything else in both directions and all forwarded traffic is dropped, so
connections opened during provisioning die when the guard loads (conntrack is
also flushed inside the VM). The preflight proves it with negative controls
(internet, gateway SSH, gateway DNS and — after the transfer — container egress),
each requiring a failed connection **and** a counter delta ≥ 1 on the named drop
rule, plus a structural check of the accept rules.

### Offline transfer

After the guard is active the VM cannot download anything.
`tools/vm/qa-fwlab-transfer.sh <commit>` (host, non-root) pins the VM's SSH host
key through the hypervisor's qemu-guest-agent channel (no trust on first use),
builds the test, probe, probe-net and sshd images and a source archive from a
clean `git archive` of the commit, writes a manifest (file SHA-256, image IDs,
source tree digest) and streams everything over SSH. Inside the VM nothing is
loaded until the checksums, the source tree digest and every image ID match.
Host tools (nft, conntrack, socat, tcpdump, dig, nc, jq, python3) are installed by
cloud-init before the guard; Python dependencies exist only inside the images.

### Lab script safety

`qa-fwlab-create` claims every path before creating it (the path must not exist)
and records its inode afterwards; rollback removes only root-owned, non-symlink
entries whose identity is unchanged, including partial output of `qemu-img`,
`cloud-localds` or `install`, and undefines the domain only if its description
carries this run's random lab id (covers a half-finished `virt-install`). An
existing lab directory, its parent and a cached base image must be root-owned,
not group/world-writable and not symlinks; the base image must be a regular,
single-link, standalone qcow2 that matches the signed checksum. All test targets are synthetic fixtures inside
the VM (Docker networks, including fixtures with otherwise-public addresses that
never leave the VM). Residual: during provisioning (package download, a few
minutes) the guard is not yet active.

| # | Test | Status |
|---|---|---|
| T1 | Baseline reachability matrix without tables (negative control) | BLOCKED (VM) |
| T2 | Matrix with both layers: only granted pairs reachable, counters increase | BLOCKED (VM) |
| T3 | Private `ip.port` grant: that pair open, other port closed, closed after timeout | BLOCKED (VM) |
| T4 | Helper refuses never-set, host address, gateway, Docker subnet, CGNAT, multi-port | logic: PASS (unit); kernel: BLOCKED |
| T5 | DNAT to host-published port dropped | BLOCKED (VM) |
| T6 | `systemctl restart docker`: tables intact, matrix unchanged | BLOCKED (VM) |
| T7 | `ufw reload`: tables intact | BLOCKED (VM) |
| T8 | `systemctl reload nftables`: host table flushed → namespace layer still denies → helper reinstalls | logic: PASS (unit); kernel: BLOCKED |
| T9 | Reboot: tables before containers, gate passes only after both layers | BLOCKED (VM) |
| T10 | One host rule deleted: namespace layer still denies; helper detects digest change | logic: PASS (unit); kernel: BLOCKED |
| T11 | Non-QA container matrix before/after identical | BLOCKED (VM) |
| T12 | IPv6 enabled by mistake: probe IPv6 still dropped | BLOCKED (VM) |
| T13 | Direct DNS (UDP 53) from probe dropped | BLOCKED (VM) |
| T14 | Rollback `nft delete table` restores T1 matrix | BLOCKED (VM) |
| T15 | Unauthorized global IP blocked | BLOCKED (VM) |
| T16 | Authorized global IP:port reachable; other port of same IP blocked | BLOCKED (VM) |
| T17 | Expiry during an active connection stops traffic | BLOCKED (VM) |
| T18 | Revocation during an active scan stops traffic; scoped conntrack delete only | logic: PASS (unit); kernel: BLOCKED |
| T19 | Host table deleted during an active scan: no unauthorized reach | logic: PASS (unit); kernel: BLOCKED |
| T20 | Helper crash, timeout, malformed export: no new access | logic: PASS (unit); kernel: BLOCKED |
| T21 | Stale or replayed export rejected (also after helper restart) | PASS (unit) |
| T22 | Compromised worker requests unapproved target: denied, nothing added | PASS (unit); kernel: BLOCKED |
| T23 | Embedded DNS and DNS exfiltration blocked | BLOCKED (VM) |
| T24 | New Docker subnet overlapping an approved target: grant denied | PASS (unit); kernel: BLOCKED |
| T25 | Canary/marker absent or stale: probe reports no success, refuses work | PASS (unit + container fixture) |
| T26 | Host rule missing while namespace still denies (canary would stay unreachable): helper digest check flags it | logic: PASS (unit); kernel: BLOCKED |
| T27 | Unexpected DNAT destination change dropped | BLOCKED (VM) |
| T28 | Probe restart / host reboot: grants and journals consistent, marker re-issued | partly PASS (probe journal, container fixture); reboot BLOCKED |
| T29 | Worker has no internet egress; probe cannot reach backend | container fixture PASS (network attachment); kernel: BLOCKED |
| T30 | Another Docker project's connectivity before/after identical | BLOCKED (VM) |

"PASS (unit)" means the decision logic is tested with a simulated runner; it is
not evidence of kernel behaviour. Exit criterion for enabling remote scanning:
every row passes in the VM with recorded counters.

## 10. Residual risks

* Kernel results come from the disposable VM `qa-fwlab-01` (32/32 at `43d068b`,
  32/32 at `2df2c1c`, 37/37 at `e27e7ab` = T1–T30 incl. T2b and T28r, T31 and the
  integrated E1–E4, each run with a real reboot); they are not a verification of
  the production host. nft 1.0.9 (host) and 1.1.3 (probe-net image) syntax,
  including the `ct original … proto-dst` concatenations, was verified there.
* Approved global targets are reachable by a compromised worker for ≤ 180 s per
  job id; approval scope is the operator's responsibility.
* `probe-net` holds `CAP_NET_ADMIN`; compromising it disables the namespace layer
  (host layer remains).
* The helper trusts Docker's view of networks and the host routing table at the
  time of each decision.

### Edge cases for final integration (status at `e27e7ab`)

1. **Saved-but-not-applied grant — fixed in Commit 5.** The write-ahead record
   is saved with `applied: false`, set to `true` (and saved) only after both
   layers have the element, and only then is the ack written. The next pass
   discards every `applied: false` record (a crashed grant; no ack was ever
   issued) and reconciliation removes any element left behind; `install()` and
   `init` re-add only applied grants. Before the fix a table reinstall within the
   TTL re-added the crashed grant's element. Unit tests simulate the kill between
   the write and the kernel change (reinstall via `sync` and via `init`); two
   mutations cover it. In the VM at `e27e7ab` the SIGKILL sweep (T20, 20
   points) and the timeout kills (T31) kept every allow-set ⊆ applied grants.
2. **Helper timeout — exercised (T31).** A lab-only drop-in set
   `TimeoutStartSec` to 150–1200 ms with a pending grant request; systemd killed
   the pass three times. After every attempt each allow-set ⊆ applied grants and a
   `granted` ack existed only for an applied grant; the next normal pass was clean.
   Residual seen at 500 ms: the kill landed after `applied: true` was saved and
   before the ack — the element stays until its TTL (≤ 180 s) although the worker
   received no ack and fails its job. It is an operator-approved target within
   the approval; a compromised worker can reach such targets anyway during a
   normal grant.
3. **Boot window.** T9 shows the activation order (nftables → qa-firewall →
   docker) and a passing gate after boot. Refusal *during* the window before
   both layers are verified is covered only indirectly (T25 stale status, T28
   namespace mismatch), not timed during a boot. Open.
4. **IPv6 forward path — reached (T12).** With a permanent neighbour entry for the
   bridge address (no neighbour discovery), the host-only run reached the forward
   rule `meta nfproto != ipv4 drop` (`scan_out` rule 1, +3) and stayed blocked.
5. **Embedded DNS local names.** With only the host layer, `127.0.0.11` still
   answers names on the probe's own network (no packet leaves the namespace);
   external names are forwarded via the TEST-NET-1 upstream and dropped (T23).
   Accepted: the probe never resolves names and nothing leaves the namespace.
6. **End-to-end authorized scan — run (E1–E4, VM).** Real producer code
   (`publish_remote`) → ACL `redis-scanner` → production runtime image as scanner
   worker (uid 65531, read-only, `QA_ACTIVE_SCANNER=1` only in the lab) → helper
   (operator approval, spool, ack, journal) → both kernel layers (exactly the
   target during the scan, empty after release) → probe → evidence stored and
   verified. Negative: no operator approval → `not_approved`, no element, no
   connection; production default `QA_ACTIVE_SCANNER=0` → refused before any grant.
