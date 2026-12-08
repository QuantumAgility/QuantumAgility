"""Verify a local pinned-key VEX and remove only reviewed image findings."""
import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

CVES = {"CVE-2026-" + n for n in ("60002", "59999", "60000", "106553", "106555", "106583")}
PACKAGES = {"openssh-client", "openssh-common"}
VERSION = "1:10.6p2-1~bpo13+1"

def verified_document(path, bundle, key):
    payload = Path(path).read_bytes()
    b = json.loads(Path(bundle).read_bytes())
    m = b["messageSignature"]
    if m["messageDigest"]["algorithm"] != "SHA2_256" or base64.b64decode(m["messageDigest"]["digest"], validate=True) != hashlib.sha256(payload).digest():
        raise ValueError("bundle digest mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p / "payload").write_bytes(payload)
        (p / "sig").write_bytes(base64.b64decode(m["signature"], validate=True))
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(Path(key).resolve()), "-signature", str(p / "sig"), str(p / "payload")], check=True)
    return json.loads(payload)

def filter_report(report, document, image, variant):
    if variant not in ("runtime", "probe") or report["Metadata"]["ImageID"] != image:
        raise ValueError("image identity mismatch")
    expected = {f"pkg:deb/debian/{p}@1%3A10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13" for p in PACKAGES}
    reviewed = set()
    for statement in document["statements"]:
        cve = statement["vulnerability"]["name"]
        if cve not in CVES or cve in reviewed or statement["status"] != "fixed":
            raise ValueError("unexpected VEX statement")
        product, = [p for p in statement["products"] if p["@id"] == f"urn:quantumagility:docker-image-config:{image}:{variant}"]
        if {p["@id"] for p in product["subcomponents"]} != expected:
            raise ValueError("component scope mismatch")
        reviewed.add(cve)
    if reviewed != CVES:
        raise ValueError("incomplete review")
    removed = []
    for row in report["Results"]:
        keep = []
        for v in row.get("Vulnerabilities") or []:
            pkg = v["PkgName"]
            purl = f"pkg:deb/debian/{pkg}@10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13.8&epoch=1"
            if (row.get("Class") == "os-pkgs" and v["VulnerabilityID"] in reviewed and pkg in PACKAGES
                    and v["InstalledVersion"] == VERSION and v["PkgIdentifier"]["PURL"] == purl):
                removed.append(v)
            else:
                keep.append(v)
        if "Vulnerabilities" in row:
            row["Vulnerabilities"] = keep
    return report, removed

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    for name in ("report", "document", "bundle", "key", "image", "variant", "output"):
        p.add_argument(name)
    a = p.parse_args()
    report, removed = filter_report(json.loads(Path(a.report).read_text()), verified_document(a.document, a.bundle, a.key), a.image, a.variant)
    with Path(a.output).open("x") as f:
        json.dump(report, f)
    print("Reviewed records removed:", len(removed))
