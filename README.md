# QuantumAgility

> **Quantum Core Institute Fork**  
> This repository is a fork of [QuantumAgility/QuantumAgility](https://github.com/QuantumAgility/QuantumAgility), maintained by **Quantum Core Institute Inc.** under the Apache License, Version 2.0.  
> All original copyright, patent, trademark, and attribution notices are preserved. See the [NOTICE](NOTICE) file and [LICENSE](LICENSE).  
> Development of this fork is independent; upstream remains unchanged.

**v1.0.0 — release validation completed.**

QuantumAgility is a self-hosted toolkit for TLS and SSH cryptographic observations, post-quantum readiness analysis, cryptographic inventory, evidence verification and authorized monitoring.

See [standalone usage](docs/STANDALONE.md), [monitoring](docs/MONITORING.md), [security policy](SECURITY.md), [changelog](CHANGELOG.md) and [roadmap](ROADMAP.md).

Experimental, evidence-based post-quantum cryptography (PQC) diagnostics and crypto-agility research.

> **Prototype, not a security certification.** Only scan systems you own or are authorized to assess. Endpoint observations are not proof of system-wide quantum safety.

## Components

- `scanner.py`: TLS 1.3 algorithm probes, certificate diagnostics, SSH hybrid key exchange.
- `scanner_v01.py`: original v0.1 implementation retained for historical tests.
- `assessment.py`: experimental readiness/agility rubric. Includes measured coverage and possible score range; unknown != failed.
- `fire_drill.py`: **ephemeral loopback-only** baseline -> ML-KEM hybrid -> rollback TLS drill with evidence and timing.
- `Dockerfile.pqc`: isolated Debian Trixie OpenSSL 3.5 environment.

## Quick start (v1.0.0)

From a clean repository checkout, build the development-only image and run the network-isolated Fire Drill first. This is not a production deployment.

```bash
docker build --no-cache -f Dockerfile.pqc -t quantumagility:pqc-1.0.0 .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --cpus 1 --entrypoint python3 quantumagility:pqc-1.0.0 /app/fire_drill.py
```

Optional TLS assessment requires a local TLS endpoint and Linux host networking. Use only an authorised loopback test endpoint; replace PORT with its listening port.

```bash
docker run --rm --network host --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --cpus 1 quantumagility:pqc-1.0.0 tls --target localhost --port PORT
```

## Development and tests

Host unit tests require Python 3.12, project dependencies from `requirements.lock`, OpenSSL 3.5+ for ML-KEM hybrid groups and ML-DSA signatures, and an OpenSSH client/server supporting ML-KEM for the SSH fixture.

```bash
python3 -m unittest discover -s tests -v
```

Alternatively, use the isolated test images from the [CI workflow](.github/workflows/ci.yml):

```bash
docker build --target test -t quantumagility:test-local .
docker run --rm --network none -e QA_DSSE_REAL_TEST=1 quantumagility:test-local python -m unittest discover -s tests
docker build -f Dockerfile.sshtest --build-arg BASE=quantumagility:test-local -t quantumagility:ssh-test-local .
docker run --rm --network none quantumagility:ssh-test-local python -m unittest discover -s tests -p "test_ssh_fixture.py" -v
```

Host SSH assessment, after verifying/pinning the server's host key:

```bash
python3 scanner.py ssh --target localhost --known-hosts /path/to/verified_known_hosts
python3 assessment.py reports/tls-v02.json
```

## Safety & interpretation

- No production config mutation, credentials or user login; Fire Drill is confined to a test process inside the container.
- The lab demo only establishes **hybrid TLS key exchange**, not post-quantum authentication; it uses a short-lived self-signed RSA test certificate.
- Observed support, configured preference, and verified deployment are distinct assertions.
- Failed single-group negotiation does **not** prove no hybrid algorithms are supported; TLS client capabilities and policy must be considered.
- Timing includes process startup / network overhead, **not** a production migration/rollback SLA.
- All GitHub backups deliberately exclude `reports/`, private network identifiers, fingerprints, host keys, secrets, and caches.
- Crypto-agility scoring remains partial pending controlled migration evidence from customer-owned environments.
- Python 3.12; unit tests: `python3 -m unittest discover -s tests -v`.

## Roadmap

Native JSON and CycloneDX 1.6 CBOM export are implemented for observed TLS/SSH evidence, alongside the Django dashboard. Exports are unsigned, observed-only inventories, not a complete inventory of keys, software or dependencies. See the [User Guide](docs/user-guide.md).

Future work follows the [roadmap](ROADMAP.md): independent security review, broader interoperability fixtures, expanded inventory and migration evidence, parser fuzzing, monitoring resilience and improved authorization/deployment usability.

## License and privacy

QuantumAgility is licensed under Apache-2.0 (see LICENSE). The project is designed for self-hosted local processing, without mandatory cloud services or telemetry. See PRIVACY.md for the policy and current limitations.

## Self-hosted Compose preview

Requires Docker Compose v2, host OpenSSL for secret generation and Python 3 for configuration checks and Redis secret generation (`tools/redis_secrets.py`).
Run `./setup-selfhost.sh` to build and start a separate stack.
Create an administrator with:

```sh
docker compose --env-file .env.selfhost -f compose.selfhost.yaml -p quantumagility-selfhost exec web python manage.py createsuperuser
```

Open http://localhost:18096/admin/ on the Docker host. Create an enabled lab Asset and a time-limited drill Authorization before launching a Fire Drill. The default deployment supports lab jobs only. Managed remote TLS/SSH scanning requires explicit host-operator opt-in (see below). Database and Redis use separate named volumes. Existing host reports are not migrated automatically. Initial builds need internet access. Web has a frontend network; complete egress isolation is not verified. Do not expose this preview publicly without TLS and a security review.

## User documentation

- [User Guide](docs/user-guide.md): Assets, Authorizations, TLS, SSH, CBOM and Monitoring.
- [Remote Scanner Setup](docs/remote-scanner-setup.md): host operator setup and target approvals.
- [Troubleshooting](docs/troubleshooting.md): common errors and safe diagnostics.

## Enabling Remote TLS and SSH Scanning

Remote scanning is **disabled by default**. The Dashboard and Authorization form
hide TLS and SSH modes until a host operator explicitly enables the scanner.
Django administrator privileges alone cannot enable network access.

On a supported Linux Docker host, follow the
[Remote Scanner Setup Guide](docs/remote-scanner-setup.md) to configure both
network policies, install the root helper, enable the optional Compose overlay,
and approve individual authorized targets. Do not bypass the kernel controls.
Only assess systems you own or have explicit permission to test.

## Validation & Assurance Lab (0.10.0)

Run `python validation_lab.py` with OpenSSL 3.5+ or use the self-hosted image with `docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges quantumagility:selfhost python validation_lab.py`. The lab creates three loopback-only TLS configurations and repeats each three times. JSON includes expected and observed classifications and raw scanner evidence. Store output locally with restricted permissions. PASS means agreement with the fixture, not independent certification. The client and fixture share OpenSSL; independent implementation checks remain planned.

## Cross-implementation validation (0.11.0)

Build the selfhost image first, then `docker build -f Dockerfile.cross -t quantumagility:cross-0.11 .` and run `docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges quantumagility:cross-0.11`. The Go standard-library TLS client and OpenSSL client each attempt a single allowed group against three loopback OpenSSL fixtures. Explicit handshake rejection is distinguished from inconclusive errors. The Go client intentionally skips certificate trust for these ephemeral fixtures only. This is interoperability evidence, not independent certification or wire-level verification.

## Wire-level verification (0.12.0)

After building the selfhost image, run `docker build -f Dockerfile.wire -t quantumagility:wire-0.12 .` and `docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges quantumagility:wire-0.12`. A bounded loopback TCP relay captures TLS byte streams from both clients. The parser reads ClientHello supported_groups/key_share, ServerHello selected group/version and plaintext alerts. Raw streams are base64 encoded with SHA-256 hashes. This is not packet capture, full TLS validation, or independent certification. Only two group identifiers are currently classified; malformed and incomplete stream handling requires further validation. Keep evidence local.

## Offline evidence bundle (0.13.0)

Use `openssl genpkey -algorithm ED25519 -out private.pem` in a private directory with umask 077; derive the public key with `openssl pkey -in private.pem -pubout -out public.pem`. Export with `python3 evidence_bundle.py export REPORT PRIVATE_KEY BUNDLE ENVIRONMENT_JSON`. Verify with `python3 evidence_bundle.py verify BUNDLE PUBLIC_KEY --allow-legacy`; since 0.18.1 the legacy 0.13 format is only accepted with this explicit flag and results are labelled `legacy: true`. Obtain the trusted public key independently. Never distribute the private key. The verifier needs Python, OpenSSL and the project source modules, not Django or a database. Export signs existing evidence retrospectively; environment metadata is operator-supplied and is not execution attestation. Replay checks wire classifications, not all report claims. Ed25519 is classical, not post-quantum. No automatic uploads.

## Post-quantum evidence signing (0.14.0)

`pq_signing.py` requires OpenSSL 3.5+ for ML-DSA-65. Generate keys locally with `openssl genpkey -algorithm ML-DSA-65 -out pq-private.pem` and derive public keys with `openssl pkey -in pq-private.pem -pubout -out pq-public.pem`. Use restrictive permissions. Export: `python pq_signing.py export BUNDLE --ed ED_PRIVATE --pq PQ_PRIVATE --report REPORT --environment ENV_JSON`. Verify: `python pq_signing.py verify BUNDLE --ed ED_PUBLIC --pq PQ_PUBLIC [--accept POLICY ...]`. The verifier, never the bundle, decides which policies are acceptable: the Python API requires a non-empty `accepted_policies` frozenset, and the CLI defaults to `dual-v1` only. A bundle whose policy is not in the accepted set is rejected. Timing fields (`subprocess_wall_ms`) measure OpenSSL process wall-clock time and are not cryptographic benchmarks. Test fixture keys (tests/fixtures) are public and are always rejected outside tests. Results carry a `signature_security` block (`verified_algorithms`, `pq_signature_verified`, `classical_signature_verified`); it describes only the evidence signatures, not whether the evidence content or the assessed system is quantum-safe. A `VerifierFailure` means OpenSSL produced no verdict (timeout, provider or load error); it is not reported as an invalid signature. Legacy bundles use evidence_bundle.py. This is a custom dual-signature format, not a standardized composite signature. Rotation, revocation, repeated benchmarks and capture-time attestation remain future work. Never upload private keys or evidence automatically.

## Key lifecycle lab (0.15.0)

`key_lifecycle.py` provides a local registry of public keys, staged/active/retired/revoked states, explicit signing policies and event history. Run the ephemeral experiment using the selfhost image and OpenSSL 3.5+: `python key_lifecycle_drill.py REPORT ENVIRONMENT_JSON`. Retired keys remain eligible for historical verification but not new signing through the registry; revoked keys are rejected regardless of report date. Verification policy is supplied independently. Registry files must be trusted and protected by the operator; event history is not tamper-proof. Registry checks do not prevent direct use of retained private keys outside this API. Concurrent revocation versus signing is not atomic. No production keys are rotated by the drill. Django integration and persistent operator CLI remain future work.

## Unified assurance dashboard (0.16.0)

The selfhost dashboard links staff-only assurance pages. To populate them, create `assurance-local/` and copy the explicitly named lab reports and public keys listed in `scans/assurance_views.py` and its evidence verification branch. This directory is mounted read-only into web and excluded from Git and Docker build. Never copy private keys. Restrict directory listing and host access. Evidence verification trusts the operator-provisioned public keys. The pages are read-only; validation and key lifecycle experiments still run via CLI. The existing authorized fire drill runs through Celery. Fresh installations without reports show unavailable status. The web port remains loopback-only.

### Private HTTPS deployment
Use the optional Compose overlay with `QA_TLS_HOST` set to your private IP or DNS name and `QA_TLS_PORT` (default 18443). Keep the same overlay on subsequent deployments:

```sh
QA_TLS_HOST=<private-ip-or-dns-name> docker compose --env-file .env.selfhost -f compose.selfhost.yaml -f compose.https.yaml -p quantumagility-selfhost up -d --build
```

Caddy issues a local CA certificate; export only its public root certificate using `docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt` with the same compose options. Verify its SHA-256 fingerprint through a trusted channel before importing it into client trust stores. Never export the CA private key. Preserve the Caddy data volume. The HTTP port redirects to HTTPS; the web container has no direct published port. HTTPS enables Secure cookies and sessions expire after 30 minutes without session-refreshing requests, or browser close. Background requests can refresh the timeout. Do not enter credentials before trusting the certificate.

## Development-only components

`Dockerfile.pqc`, `Dockerfile.wire`, `Dockerfile.cross`, `compose.yaml` and the non-container job modes (`QA_CONTAINER_MODE` unset) are for local development only. They are not covered by the runtime image checks, the network policy or the release procedure. Production uses `Dockerfile` (target `runtime`) with `compose.selfhost.yaml` and `compose.https.yaml`; see `docs/DEPLOY-0.18.1.md`.
