# Network enforcement design (v0.18.2 proposal)

Status: **design only**. Nothing in this document has been applied. Real
deployment addresses are intentionally not recorded here; keep them in
`deploy/network-policy.json` (git-ignored). Evidence produced by the
application records `kernel_enforcement: not_verified` until the checks in
"Startup gate" below exist and pass.

## 1. Why application checks are not enough

`netpolicy.py` decides which targets a managed scan may contact, but it runs in
the same process an SSRF bug would abuse. A kernel-level control must still hold
when the application is bypassed (bug, dependency compromise, crafted argument).

## 2. Traffic classes that must be handled separately

| Class | Netfilter path | Notes |
|---|---|---|
| Container -> host's own addresses (bridge gateway, LAN IP, VPN IPs, other bridges' gateways) | **INPUT** | Not seen by `DOCKER-USER`/FORWARD. Applies to `internal: true` networks too. |
| Container -> other hosts / internet | **FORWARD** | Docker's `DOCKER-USER` is evaluated here, but so is any nftables `forward` hook. |
| Container -> host published port (`host-ip:port`) | PREROUTING DNAT, then FORWARD to the target container (or INPUT if userland proxy) | Match on `ct original ip daddr` as well as post-DNAT `ip daddr`. |
| Container -> container on the **same bridge** | Bridge layer only | Without `br_netfilter` iptables/nftables `inet` hooks never see it. Isolate by network membership. |
| Container -> Docker embedded DNS (127.0.0.11) | Inside the container namespace; dockerd forwards upstream from the host namespace | Cannot be filtered by host rules on the bridge interface; see section 6. |

## 3. Rule precedence (corrected)

Order is **never-deny -> scoped private allow -> private deny -> accept global**.
A private allow entry can never open a "never" range.

```
table inet quantumagility {
  # Never reachable from the scan bridge, whatever the application approved.
  set never_v4 {
    type ipv4_addr; flags interval
    elements = { 0.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
                 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15,
                 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4,
                 168.63.129.16,
                 <every Docker subnet on this host>, <host management/VPN/CI ranges> }
  }
  # RFC 1918 targets with an application approval; ip . port, auto-expiring.
  set private_allow {
    type ipv4_addr . inet_service; flags timeout
  }
  set private_v4 {
    type ipv4_addr; flags interval
    elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }
  }

  chain input {
    type filter hook input priority filter - 10; policy accept;
    iifname { "qa-scan0", "qa-probe0" } ct state established ct direction reply accept
    iifname { "qa-scan0", "qa-probe0", "qa-backend0" } counter drop
  }

  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    # Replies to connections the probe opened; nothing related/new is let in this way
    iifname "qa-scan0" ct state established ct direction original accept
    iifname "qa-scan0" ip daddr @never_v4 counter drop
    iifname "qa-scan0" ct original ip daddr @never_v4 counter drop
    iifname "qa-scan0" ip daddr . tcp dport @private_allow counter accept
    iifname "qa-scan0" ip daddr @private_v4 counter drop
    iifname "qa-scan0" meta nfproto ipv6 counter drop
    iifname "qa-scan0" meta l4proto != tcp counter drop
    # Nothing on the internet may open connections towards the probe
    oifname "qa-scan0" ct state new counter drop
  }
}
```

Notes on the choices above:

* **Established exceptions** are limited to `established` (not `related`) and to
  the direction that matches the scan flow. ICMP errors are dropped; scans only
  need TCP.
* **DNAT**: matching `ct original ip daddr` prevents reaching a host-published
  port through the host's address even though the post-DNAT destination is a
  container address in another subnet.
* **IPv6**: QA networks have no IPv6 today; IPv6 from the scan bridge is dropped
  regardless, so enabling IPv6 later cannot silently open a path.
* **Protocols**: only TCP leaves the scan bridge (TLS and SSH). UDP is dropped,
  which also blocks direct DNS from the probe.

## 4. Private firewall allow entries

* Scope: exactly one `ip . port` element per approved authorization, never a
  subnet, never a port range.
* Lifetime: element `timeout` = min(private approval expiry, authorization
  expiry) - now. Expiry in the kernel does not depend on the application.
* Ownership: added by a root-owned host helper that reads an approvals export
  and validates each entry against `deploy/network-policy.json`
  (`private_networks`, never `protected_networks`). The application cannot write
  firewall state; private scanning therefore needs two independent keys.
* Revocation: deleting the approval removes the element on the next helper run;
  the timeout bounds the worst case.

## 5. Process separation in v0.18.2: scanner worker and credential-free probe

Moved from v0.19 into v0.18.2 (design only here).

```
 web, lab worker --- [qa-backend0, internal] --- db, redis
 scanner-worker ----/        |
       |              (DB + Redis credentials, no egress)
       +--- [qa-probe0, internal] --- probe --- [qa-scan0] --- internet (global unicast)
                                       (no credentials, no backend access)
```

* `scanner-worker`: Celery consumer for the `scanner` queue. Re-runs
  authorization and network policy, then sends one request to the probe:
  `{job_id, mode, ip, port, server_name, known_host_line, policy_sha256,
  allow_private}`. It has no route to the internet.
* `probe`: tiny HTTP-over-Unix-socket or loopback-free service on `qa-probe0`
  only, plus `qa-scan0`. It re-validates the request with `netpolicy` (same
  policy file, same SHA-256), runs `scanner.py` in managed mode with a minimal
  environment, returns bounded JSON. It holds no database, Redis or Django
  secrets, mounts nothing writable except tmpfs, and runs read-only.
* Mutual authentication on `qa-probe0`: a per-deployment shared secret or a
  Unix socket in a shared volume with file permissions; requests carry the job
  ID and are single-use.
* No Docker socket anywhere.

Result: the only process with internet egress has no credentials, and the
process with credentials has no egress.

## 6. Docker embedded DNS

The probe only connects to IP literals, so it needs no name resolution. Because
embedded DNS is answered and forwarded by dockerd in the host namespace, host
rules on `qa-scan0` cannot block it. Mitigations: the probe image sets an empty
`/etc/resolv.conf` (read-only mount) and the probe code never resolves names;
DNS-based exfiltration from a compromised probe remains a residual risk until the
probe runs with `network_mode` restricted to a network whose DNS is disabled.

## 7. Startup gate: no scanner without rules

1. A host systemd unit `qa-firewall.service` loads the table from a file
   (`nft -f`) and is `Before=` the compose unit that starts the probe;
   the compose unit `Requires=` it.
2. The probe runs a **canary self-test** at start and before each job: TCP
   connect to its bridge gateway on a known open host port and to one address in
   `never_v4` must fail within a short timeout. If either succeeds the probe
   refuses work and reports `kernel_enforcement: failed`.
3. Only when the canary passes does the probe report
   `kernel_enforcement: verified_canary` in evidence. The application never
   claims more than what the canary observed.

## 8. Restart behaviour

* **Docker restart**: Docker rewrites its own iptables chains; the separate
  nftables table is untouched. Verify with `nft list table inet quantumagility`
  after `systemctl restart docker`.
* **nftables service reload**: a base configuration starting with
  `flush ruleset` deletes every nftables table, including this one. Load the
  table from an include placed after the flush, or run `qa-firewall.service`
  with `After=nftables.service` and `PartOf=nftables.service` so it is re-applied.
* **ufw reload**: on a host where `iptables` is the legacy backend, ufw does not
  touch nftables tables. Verify; do not assume.
* Mixed stacks: a packet must pass every layer; a drop in this table is final
  even if Docker or ufw accept it.

## 9. Impact on other production services

* Every rule matches `iifname`/`oifname` of QA bridges only. Other bridges,
  libvirt, LXD and VPN interfaces are not matched.
* Pin QA bridge names (`com.docker.network.bridge.name`) and subnets first, so
  rules cannot drift onto another project's bridge after a recreate.
* Before/after probe matrix must also be run from one non-QA container to show
  its behaviour is unchanged.

## 10. Rollout and rollback

1. Pin subnets and bridge names; regenerate `deploy/network-policy.json`.
2. Record the probe matrix (scanner/probe container and one non-QA container).
3. Apply the table with `nft -f`; re-run the matrix; check drop counters.
4. Run the test suite and one authorized scan against a known public fixture.
5. Rollback: `nft delete table inet quantumagility` (one atomic command).

## 11. Temporarily stopping the active scanner (operations note)

While kernel enforcement is missing, stopping the scanner service removes the
SSRF path entirely; lab modes keep working.

* Effect: jobs routed to the `scanner` queue stay in Redis and their Job rows
  stay `queued`. The launch view refuses new jobs while any job is
  `queued`/`running`, so a stuck remote job also blocks lab launches.
* Procedure:
  1. Confirm no job is `queued` or `running`; if one is, wait or mark it failed
     (`error="Scanner paused"`).
  2. `docker compose -f compose.selfhost.yaml stop scanner`. With
     `restart: unless-stopped` a manually stopped container stays stopped across
     Docker daemon restarts.
  3. A later `docker compose up -d` starts it again; use
     `docker compose up -d --scale scanner=0` or a profile to keep it off.
  4. Optionally revoke remote authorizations so the UI cannot queue new remote
     jobs that would sit in Redis.
* Resume: `docker compose -f compose.selfhost.yaml start scanner`.
