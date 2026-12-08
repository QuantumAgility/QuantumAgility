"""Derive a Trivy VEX projection for an explicitly reviewed image only."""
import argparse
import json
from pathlib import Path

def project(document, report, variant):
    image = report["Metadata"]["ImageID"]
    if variant not in ("runtime", "probe"):
        raise ValueError("unknown variant")
    statement, = document["statements"]
    if statement["status"] != "fixed" or statement["vulnerability"]["name"] != "CVE-2026-60002":
        raise ValueError("unreviewed statement")
    product, = [p for p in statement["products"] if p["@id"] == f"urn:quantumagility:docker-image-config:{image}:{variant}"]
    expected = {
        f"pkg:deb/debian/{pkg}@1%3A10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13"
        for pkg in ("openssh-client", "openssh-common")
    }
    if {p["@id"] for p in product["subcomponents"]} != expected:
        raise ValueError("unreviewed components")
    purls = set()
    for row in report["Results"]:
        for v in row.get("Vulnerabilities", []):
            if v["VulnerabilityID"] != "CVE-2026-60002":
                continue
            pkg = v["PkgName"]
            if pkg not in ("openssh-client", "openssh-common"):
                continue
            purl = f"pkg:deb/debian/{pkg}@10.6p2-1~bpo13%2B1?arch=amd64&distro=debian-13.8&epoch=1"
            if v["InstalledVersion"] != "1:10.6p2-1~bpo13+1" or v["PkgIdentifier"]["PURL"] != purl:
                raise ValueError("unreviewed package version or PURL")
            purls.add(purl)
    if len(purls) != 2:
        raise ValueError("expected two reviewed packages")
    statement["products"] = [{"@id": p} for p in sorted(purls)]
    return document

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("document", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("variant", choices=("runtime", "probe"))
    p.add_argument("output", type=Path)
    a = p.parse_args()
    result = project(json.loads(a.document.read_text()), json.loads(a.report.read_text()), a.variant)
    with a.output.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")

if __name__ == "__main__":
    main()
