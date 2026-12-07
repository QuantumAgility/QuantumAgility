# Standalone core (0.19 development)

Linux, Python 3.12+, OpenSSL 3.5+ and recent OpenSSH (10 recommended).
The Python package does not require Django, Redis, Celery or PostgreSQL.
Install from a trusted local wheel into a virtual environment:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.probe.lock
python -m pip install --no-deps ./dist/quantumagility-0.19.0.dev0-py3-none-any.whl
quantumagility version
```

The existing probe lock covers the standalone runtime dependencies.
Build tooling and the wheel itself are not covered by this dependency lock.
Verify release artifact hashes independently.

Only scan targets you have permission to assess. Supply a trusted local
network policy with protected management and infrastructure networks.
Only pinned IPv4 addresses are accepted; private addresses also require
an explicit private-network policy entry and --allow-private.
The --authorized flag is an operator declaration, not independent approval.
Standalone mode does not install or verify kernel firewall isolation.
Run it as an unprivileged user in an independently restricted environment.
Do not expose this CLI as a remote scanning service.

Use scan tls --help or scan ssh --help for options. SSH host keys must
be independently obtained; without a trusted key, negotiation observations
do not establish verified host identity. TLS negotiation and certificate
trust are reported separately. Scan exit 0 means a report was produced,
not that the handshake, identity or readiness checks passed.

Use assess REPORT to evaluate scanner observations (experimental rubric,
not certification). Use verify BUNDLE --ed ED_PUBLIC --pq PQ_PUBLIC for
offline dual-signature verification. Trust keys independently of the bundle.
Legacy verification requires --legacy --ed ED_PUBLIC; alternate signature
policies require explicit --accept. Test keys remain rejected.
Exit 0 means a result was produced; 2 means invalid/rejected input or
evidence; 3 means an operational I/O or verifier failure.
JSON results go to stdout, diagnostics to stderr (argparse usage errors
are text). Existing web/probe execution remains separate and unchanged.
