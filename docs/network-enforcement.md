# Network enforcement design (v0.18.2 proposal)

Status: **design only**. Nothing in this document has been applied. Real
deployment addresses are intentionally not recorded here; use the placeholders
and keep the deployment-specific values in `deploy/network-policy.json`
(git-ignored).

## Why application checks are not enough

`netpolicy.py` decides which targets a managed scan may contact, but it runs
inside the process that would be abused by an SSRF bug. A kernel-level control
is needed so that a bypass of the application (bug, dependency compromise,
crafted subprocess argument) still cannot reach internal systems.

## Findings that shape the design

1. Docker publishes container traffic through **FORWARD** (`DOCKER-USER`), but a
   container talking to the **host's own addresses** (its bridge gateway, the
   LAN address, VPN addresses, other bridges' gateways) is **INPUT** traffic.
   `DOCKER-USER` never sees it. Every host service bound to `0.0.0.0` is
   therefore reachable from every bridge, including `internal: true` networks.
2. An `internal: true` network only removes the external route. The host still
   owns the bridge gateway address, so host INPUT exposure is unchanged.
3. Without `br_netfilter`, traffic between containers on the **same bridge** is
   not seen by iptables at all. Isolation inside a bridge must come from network
   membership, not firewall rules.
4. A host may run several firewall layers at once (Docker on iptables-legacy,
   ufw, an nftables service). A packet must be accepted by every layer; a drop
   in any one table is final. Rules that must survive Docker restarts should not
   live in Docker-managed chains.
5. Compose assigns bridge subnets dynamically. The network policy must list the
   exact subnets, so they should be pinned in compose (IPAM) before enforcement.
6. VPN overlays (ZeroTier, WireGuard, Tailscale) commonly use RFC 1918 or the
   CGNAT block (100.64.0.0/10). Both must be denied for scan egress by default.

## Target architecture

```
            +-------------------- host --------------------+
            |                                               |
 web ---- [qa_backend  internal]---- db, redis              |
 worker --/        |                                        |
 scanner-worker --/  (DB/Redis only; no egress)             |
            |                                               |
 scanner-worker ---- [qa_probe_link internal] ---- probe    |
            |                                    |          |
            |                     [qa_scan_egress, bridge name qa-scan0]
            |                                    |          |
            +------------------------------------|----------+
                                                 v
                                     internet (global unicast only)
```

Phase 1 (v0.18.2, firewall only, current container layout):

* Pin compose subnets and bridge names (`com.docker.network.bridge.name`):
  `qa-backend0`, `qa-scan0`, `qa-front0`. Generate `deploy/network-policy.json`
  from them.
* One dedicated nftables table, independent from Docker and ufw:

```
table inet quantumagility {
  set scan_deny_v4 {
    type ipv4_addr; flags interval
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
                 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
                 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15,
                 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4,
                 168.63.129.16 }
  }
  set scan_private_allow_v4 { type ipv4_addr; flags interval }   # empty by default

  chain input {
    type filter hook input priority filter - 10; policy accept;
    iifname { "qa-scan0", "qa-backend0" } ct state established,related accept
    iifname { "qa-scan0", "qa-backend0" } counter drop          # no host services
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    iifname "qa-scan0" ct state established,related accept
    iifname "qa-scan0" ip daddr @scan_private_allow_v4 counter accept
    iifname "qa-scan0" ip daddr @scan_deny_v4 counter drop
    iifname "qa-scan0" meta nfproto ipv6 counter drop
  }
}
```

* Private network scanning needs **two keys**: the application approval
  (superuser, justification, expiry) and an explicit element in
  `scan_private_allow_v4`. The application cannot add firewall elements.
* Decommission stale development stacks that still publish database or broker
  ports.

Phase 2 (v0.19): split the scanner into `scanner-worker` (backend only, holds
DB/Redis credentials, no egress) and `probe` (egress only, no credentials,
re-applies `netpolicy`). The worker sends the approved target to the probe over
an internal link network. This removes the current situation where the process
with database credentials also has internet egress. No Docker socket is used.

## Rollout and rollback

1. Record a baseline probe matrix from the scanner container (connect-only to
   host gateway ports, other bridges, LAN gateway, VPN addresses, DB/Redis,
   one public address).
2. Apply the nftables table with `nft -f` from a file; do not edit Docker or ufw
   chains.
3. Re-run the probe matrix. Expected: host/LAN/VPN/other bridges blocked,
   DB/Redis reachable over `qa-backend0`, public address reachable.
4. Run the full test suite and one authorized scan against a known public
   fixture.
5. Rollback: `nft delete table inet quantumagility` (single atomic command).
   Persist only after a soak period, via an include file loaded after the base
   nftables configuration.

## Verification checklist

* `nft list table inet quantumagility` shows non-zero drop counters during the
  probe matrix.
* Docker restart does not remove the table.
* ufw reload does not remove the table.
* nftables service reload does not remove the table (check for `flush ruleset`
  in the base configuration before persisting).
