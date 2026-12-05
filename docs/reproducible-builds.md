# Reproducible builds and supply chain (0.18.1)

## What is pinned

| Input | Pinning | Where |
|---|---|---|
| Debian base (`debian:trixie-slim`) | OCI index digest | `Dockerfile` `ARG DEBIAN_IMAGE` |
| Go toolchain (`golang:1.25-bookworm`, Go 1.25.14) | OCI index digest | `Dockerfile` `ARG GO_IMAGE` |
| PostgreSQL 16.14, Redis 7.4.8, Caddy 2.11.9 | OCI index digest | compose files, CI |
| Python 3.13.5, OpenSSL 3.5.10, OpenSSH client 10.0p1 (Debian), CA bundle, pip wheel | exact Debian package versions | `Dockerfile` `apt-get install pkg=version` |
| openssh-server (test image only) | exact version, equal to the client | `Dockerfile.sshtest` |
| Python packages, including transitive ones (34) | version + SHA-256 hashes, `pip install --require-hashes --no-deps` | `requirements.lock` (generated from `requirements.txt`) |
| GitHub Actions | full commit SHA (`actions/checkout` v4.4.0) | `.github/workflows/ci.yml` |

Digests were taken from the registry with `docker buildx imagetools inspect`
and confirmed by pulling (Docker verifies content against the digest). For
PostgreSQL and Redis the digest currently running in production was chosen
instead of the newer tag target, so a deploy does not change those versions.

## Runtime and test images

`Dockerfile` has two targets:

* `runtime` (default; used by compose): application code from an explicit
  allowlist, no `tests/`, `tools/`, `docs/`, `deploy/`, no `scans/test_*.py`,
  `scans/testing.py`, fixture generator or synthetic keys, no sshd.
* `test` (CI): runtime contents plus tests, fixtures and tools.
  `Dockerfile.sshtest` adds a pinned `openssh-server` on top of `test`.

`tools/check_runtime_image.sh` fails the build if any of those paths, secrets
(`.env*`, `*.pem`, `*.key`, `*.p12`), deployment network policy, Dockerfiles,
compose files or local data appear in the runtime image, if the manifest is not a
runtime manifest, or if application modules cannot be imported. `.dockerignore`
keeps secrets and local data out of the build context; patterns use `**/` because
plain patterns only match the context root.

## Build manifest

`/app/BUILD-MANIFEST.json` records: source commit (`SOURCE_COMMIT` build arg),
base image digests, build architecture, Python, OpenSSL, OpenSSH and Go versions,
pinned APT package versions, SHA-256 of `requirements.lock` and the locked
package list. It describes inputs; it does not identify the resulting image
digest (that is only known after the build).

## Build reproducibility vs byte-for-byte reproducibility

* **Build reproducibility (input level)**: the same source commit resolves to the
  same base images, Debian package versions and Python packages. This holds while
  the pinned Debian versions remain downloadable (see below).
* **File-tree reproducibility (measured)**: two `--no-cache` builds of the
  runtime target from the same commit on the same host produced identical
  SHA-256 for all 8 814 files under `/app`, `/opt/qa` and `/usr/local/bin/go-probe`,
  and the same installed Debian package set. This required removing
  timestamp-based `.pyc` files and generating `unchecked-hash` bytecode.
* **Byte-for-byte image reproducibility: not achieved.** The two builds had
  different image IDs (layer timestamps, dpkg/apt metadata, logs). Not verified
  across hosts, architectures or dates. The project makes no byte-for-byte claim.

Further steps if needed later: `SOURCE_DATE_EPOCH` with BuildKit
`rewrite-timestamp=true`, removal of apt/dpkg logs and caches, and comparison by
an independent builder.

## Debian packages and snapshots

Debian removes superseded package versions from the regular and security mirrors.
A pinned version that has been superseded makes `apt-get install` fail. This is
intentional: the build stops instead of silently installing a different OpenSSL
or OpenSSH. Rebuilding an old release then needs `snapshot.debian.org`:

```
# in the base stage, before apt-get update (evaluate before adopting)
RUN printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261205T000000Z trixie main\n\
deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20261205T000000Z trixie-security main\n' \
    > /etc/apt/sources.list.d/snapshot.list && rm -f /etc/apt/sources.list.d/debian.sources
```

Snapshot builds are slower and depend on snapshot.debian.org availability; they
are not enabled by default.

## Dependency update procedure

1. **Trigger**: Debian security advisory (DSA/DLA) for a pinned package, a
   GitHub/OSV advisory for a locked Python package, a new upstream image digest
   with security fixes, or the build failing because a pinned Debian version was
   superseded.
2. **Branch**: `deps/<yyyy-mm-dd>-<topic>`; one topic per branch.
3. **Base images**: `docker buildx imagetools inspect <image>:<tag>` → record the
   index digest; pull it and record the tool version from inside the image.
4. **Debian packages**: build the `base` stage without pins in a scratch branch,
   read `dpkg-query -W` for the pinned list, update the pins.
5. **Python**: edit `requirements.txt` (top-level only), regenerate the lock in a
   throwaway container with a pinned `pip-tools`:
   `pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements.lock requirements.txt`;
   review the diff (new transitive packages, removed hashes).
6. **Actions**: `git ls-remote https://github.com/<owner>/<action> refs/tags/<tag>`;
   pin the full SHA with the tag as a comment.
7. **Verify**: full CI (unit, Django, SSH fixture, Celery e2e, runtime content
   check, full lab in the runtime image, evidence regression corpus) plus
   verification of existing evidence bundles.
8. **Record**: changed versions and the reason in the commit message; the build
   manifest of the new image is the deployed record.
9. **Deploy** with the normal release procedure; keep the previous image tag for
   rollback.
