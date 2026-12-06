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

## Release builds and provenance

* Release images are built with `tools/release_build.sh <ref> <tag>`: the build
  context is `git archive <commit>` (tracked files only; untracked, ignored or
  locally modified files, `.env*`, reports, keys and `deploy/network-policy.json`
  cannot enter), the build uses `--no-cache`, and the script fails unless the
  manifest's `source_commit` equals the commit and its `source_tree_sha256`
  equals the digest of the archive (`tools/source_digest.py`). A tracked file
  excluded by `.dockerignore` or a changed file therefore fails the release.
* `pip check` runs in the build and again in the runtime content check.
* The build manifest is **not a cryptographic provenance attestation**: it is
  unsigned and states `provenance.attestation: "none"`. Anyone able to rebuild or
  modify the image can change it. Signed provenance (in-toto/SLSA) is deferred.

### Build cache

BuildKit keeps intermediate layers, including the `source` stage that holds the
whole build context. Development builds from a working tree may therefore leave
untracked-but-not-ignored files in the host's build cache. Mitigations: release
builds use a clean archive and `--no-cache`; `.dockerignore` excludes secrets and
local data; the cache lives only on the build host. The build host is shared with
other projects, so cache pruning must be targeted
(`docker builder prune --filter until=<duration>`) and agreed, not automatic.

## Runtime filesystem

* `/app` (source, bytecode, static files, `BUILD-MANIFEST.json`), `/opt/qa` and
  `/usr/local/bin/go-probe` are root-owned and not writable by the application
  user (UID 65534); verified by `tools/check_runtime_image.sh`.
* Static files are collected at build time (`/app/staticfiles/.prebuilt`).
* The only writable path needed at runtime is `/tmp`. Web (gunicorn and static
  files), migrations, lab pipeline, key lifecycle drill and the Celery worker were
  run with `--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev` in an isolated
  environment (`tools/check_readonly_runtime.sh`, `tools/ci_celery_e2e.sh`).
  Enabling `read_only` in production compose is left for the v0.18.2 deployment
  change.

## Build reproducibility vs byte-for-byte reproducibility

* **Build reproducibility (input level)**: the same source commit resolves to the
  same base images, Debian package versions and Python packages. This holds while
  the pinned Debian versions remain downloadable (see below).
* **File-tree reproducibility (measured)**: two `--no-cache` builds of the
  runtime target from the same commit on the same host produced identical
  SHA-256 for every file under `/app`, `/opt/qa` and `/usr/local/bin/go-probe`
  (8 814 files at 0.18.1-rc0; re-measured for RC1 in the release notes),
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
