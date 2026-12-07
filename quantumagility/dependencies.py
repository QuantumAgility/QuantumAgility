"""Local runtime inventory; no remote inspection or package installation."""
import importlib.metadata as metadata
import ssl
import sys
import subprocess

def version_command(args):
    try:
        p = subprocess.run(args, capture_output=True, timeout=5, stdin=subprocess.DEVNULL)
        if p.returncode != 0:
            return None
        return (p.stdout+p.stderr).decode("utf-8","replace").strip()[:512]
    except (OSError, subprocess.TimeoutExpired):
        return None

def inventory():
    packages = []
    for name in ("cryptography","cffi","pycparser","pyOpenSSL","PyNaCl","paramiko","bcrypt","certifi"):
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
        packages.append({"name":name,"version":version,"source":"installed-distribution-metadata"})
    return {"schema":"qa-runtime-inventory-1",
            "scope":"local execution environment only; not remote endpoint dependencies",
            "python":sys.version.split()[0],
            "python_ssl":ssl.OPENSSL_VERSION,
            "openssl_cli":version_command(["openssl","version"]),
            "openssh_cli":version_command(["ssh","-V"]),
            "packages":packages,
            "coverage":"selected packages and executable versions; not a complete SBOM or proof of algorithm usage"}
