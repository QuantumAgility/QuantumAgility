"""Image içinde build manifest üretir (Docker build aşamasında çalışır).

Manifest, build girdilerini kaydeder; byte-for-byte reproducibility iddiası taşımaz.
Kullanım: python3 tools/build_manifest.py <variant> <requirements.lock> <go-version-file> <çıktı>
Ortam: SOURCE_COMMIT, GO_IMAGE, DEBIAN_IMAGE (Dockerfile ARG'larından).
"""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

APT_PACKAGES = ("python3", "python3.13", "libpython3.13-stdlib", "python3-venv", "python3-pip-whl",
                "openssl", "libssl3t64", "openssh-client", "ca-certificates")


def command(args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise SystemExit(f"manifest: {args[0]} failed")
    return (p.stdout or p.stderr).strip()


def locked_packages(text):
    return sorted(m.group(1) for m in re.finditer(r"^([A-Za-z0-9_.-]+==[^\s\\]+)", text, re.M))


def source_tree():
    """Build context özeti: tools/source_digest.py çıktısı (özet ve dosya sayısı)."""
    path = os.environ.get("SOURCE_DIGEST_FILE", "/opt/qa-build/source-digest")
    digest, count = open(path, encoding="utf-8").read().split()
    return {"sha256": digest, "files": int(count)}


def main():
    variant, lock_path, go_path, output = sys.argv[1:5]
    with open(lock_path, "rb") as handle:
        lock = handle.read()
    apt = {}
    for line in command(["dpkg-query", "-W", "-f", "${Package}=${Version}\n", *APT_PACKAGES]).splitlines():
        name, _, version = line.partition("=")
        apt[name] = version
    missing = sorted(set(APT_PACKAGES) - set(apt))
    if missing:
        raise SystemExit(f"manifest: missing packages {missing}")
    manifest = {
        "schema": "qa-build-manifest-1",
        "variant": variant,
        "source_commit": os.environ.get("SOURCE_COMMIT") or "unknown",
        "source_tree_sha256": source_tree(),
        "base_images": {"go": os.environ["GO_IMAGE"], "debian": os.environ["DEBIAN_IMAGE"]},
        "build_architecture": {"dpkg": command(["dpkg", "--print-architecture"]), "machine": platform.machine()},
        "python_version": platform.python_version(),
        "openssl_version": command(["openssl", "version"]),
        "openssh_version": command(["ssh", "-V"]),
        "go_version": open(go_path, encoding="utf-8").read().strip(),
        "apt_packages": apt,
        "dependency_lock": {"file": "requirements.lock", "sha256": hashlib.sha256(lock).hexdigest(),
                            "packages": locked_packages(lock.decode("utf-8"))},
        "provenance": {
            "type": "unsigned build manifest",
            "attestation": "none",
            "note": "Records build inputs for review. It is not a signed provenance attestation; it can be altered by anyone who can rebuild or modify the image.",
        },
        "reproducibility": {
            "inputs_pinned": ["base image digests", "APT package versions", "Python packages with hashes", "Go toolchain image"],
            "byte_for_byte": "not verified",
            "note": "APT versions are pinned but resolved from live Debian mirrors; superseded versions may disappear. See docs/reproducible-builds.md.",
        },
    }
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")


if __name__ == "__main__":
    main()
