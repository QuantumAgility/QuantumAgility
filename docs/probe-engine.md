# Credential-free probe (v0.18.2 development)
Remote acceptance is hard-disabled in the production Compose file. The old
scanner profile cannot run a scanner worker. The separate fixture Compose
file is for isolated testing only, not a production overlay.

The worker retains authorization and database access; it sends a fixed
request over a Unix socket. The probe independently validates the policy
digest, canonical IPv4, port, SNI and pinned SSH key. It has a distinct UID
65533, accepts worker UID 65534 via Linux SO_PEERCRED, and uses group 65534
for socket access. Provision the socket directory as 65533:65534 mode 0750;
mount it read-only in the worker and writable in the probe. A stale socket
causes startup failure; remove it only when the service is stopped.

Requests are length-framed strict JSON, capped at 16 KiB; replies at 8 MiB.
The client checks the job ID, target, mode and policy context. Result internals
remain the existing scanner evidence schema, not an independent attestation.
The single-threaded service rejects duplicate job IDs during its lifetime
(up to 100,000 IDs, then fails closed). Restart resets this cache; durable
replay protection is not implemented. The database atomic job claim remains.
The worker is trusted to assert private approval; the probe has no database
access. Kernel enforcement must independently restrict private destinations.

The dedicated image contains only scanner modules and hash-locked crypto
dependencies, no Django or broker client. Fixture Compose uses an internal
network, read-only rootfs, dropped capabilities and no-new-privileges.
Production wiring, socket provisioning, firewall and startup gate remain
pending. Docker internal networks do not guarantee host isolation.
Evidence continues to report kernel_enforcement: not_verified.
