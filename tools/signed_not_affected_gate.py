"""Apply signed, narrowly scoped package-absence VEX statements."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

from image_filesystem import filesystem, package_status, require
from signed_vex_gate import verified_document
from verify_image_archive import verify

VARIANTS = {"runtime", "probe"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def fields(obj, expected):
    require(isinstance(obj, dict) and set(obj) == set(expected.split()),
            "Unexpected or missing fields")


def strings(values):
    require(isinstance(values, list) and bool(values)
            and all(isinstance(v, str) and v.strip() for v in values)
            and len(set(values)) == len(values), "Invalid string list")


def statements(document, root, today):
    fields(document, "schema statements")
    require(document["schema"] == "qa-not-affected-vex-1", "Invalid schema")
    require(isinstance(document["statements"], list) and document["statements"],
            "Empty statements")
    for s in document["statements"]:
        fields(s, "vulnerability status justification products absent_packages expires impact_statement evidence")
        fields(s["vulnerability"], "name")
        require(re.fullmatch(r"CVE-\d{4}-\d{4,}", s["vulnerability"]["name"]), "Invalid CVE")
        require(s["status"] == "not_affected", "Invalid status")
        require(s["justification"] == "vulnerable_code_not_present", "Invalid justification")
        require(re.fullmatch(r"\d{4}-\d{2}-\d{2}", s["expires"])
                and today < date.fromisoformat(s["expires"]), "Expired or invalid expiry")
        strings(s["absent_packages"])
        require(all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", p) for p in s["absent_packages"]), "Invalid package name")
        require(isinstance(s["impact_statement"], str) and s["impact_statement"].strip(), "Missing impact")
        evidence = Path(s["evidence"])
        require(not evidence.is_absolute() and ".." not in evidence.parts
                and evidence.parts[:2] == ("docs", "security")
                and (root / evidence).resolve().is_relative_to(root.resolve())
                and (root / evidence).is_file(), "Invalid evidence path")
        require(isinstance(s["products"], list) and s["products"], "Empty products")
        for p in s["products"]:
            fields(p, "PkgName InstalledVersion PURL variants")
            strings([p["PkgName"], p["InstalledVersion"], p["PURL"]])
            strings(p["variants"])
            require(set(p["variants"]) <= VARIANTS, "Invalid variant")
            require(p["PURL"].startswith("pkg:deb/debian/" + p["PkgName"] + "@"), "Invalid PURL")
            yield s, p


def filter_documents(report, documents, installed, variant, root, today):
    require(variant in VARIANTS, "Invalid variant")
    scopes = set()
    audit = []
    targets = []
    for path, digest, doc in documents:
        for s, p in statements(doc, root, today):
            key = (s["vulnerability"]["name"], p["PkgName"], p["InstalledVersion"], p["PURL"])
            for v in p["variants"]:
                require((key, v) not in scopes, "Duplicate statement")
                scopes.add((key, v))
            if variant not in p["variants"]:
                continue
            require(not set(s["absent_packages"]) & installed, "Absent package present")
            targets.append((key, path, digest, s["expires"]))
    for key, path, digest, expires in targets:
        matches = []
        for row in report["Results"]:
            if row.get("Class") != "os-pkgs":
                continue
            for v in row.get("Vulnerabilities") or []:
                if (v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
                        v["PkgIdentifier"]["PURL"]) == key:
                    require(v["Severity"] in {"UNKNOWN", "LOW", "MEDIUM", "HIGH"}, "CRITICAL or unknown severity cannot be removed")
                    matches.append((row, v))
        require(len(matches) == 1, "Missing or duplicate matching finding")
        row, v = matches[0]
        row["Vulnerabilities"].remove(v)
        audit.append(dict(CVE=key[0], package=key[1], document=path,
                          sha256=digest, expires=expires))
    return report, audit


def load_documents(directory, key):
    documents = []
    for path in sorted(directory.glob("*.openvex.json")):
        bundle = path.with_name(path.name.replace(".openvex.json", ".sigstore.json"))
        payload = path.read_bytes()
        doc = verified_document(path, bundle, key)
        require(doc == json.loads(payload, object_pairs_hook=unique_object)
                and path.read_bytes() == payload, "Payload changed")
        documents.append((str(path), hashlib.sha256(payload).hexdigest(), doc))
    return documents


def installed_packages(archive, docker_id, config_id, names):
    require(verify(archive, docker_id) == config_id, "Archive identity mismatch")
    metadata, = json.loads(subprocess.check_output(["docker", "image", "inspect", docker_id]))
    require(metadata["Id"] == docker_id and metadata["Os"] == "linux"
            and metadata["Architecture"] == "amd64"
            and not metadata["Config"].get("Volumes"), "Image platform mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        rootfs = Path(tmp) / "rootfs.tar"
        container = subprocess.check_output(["docker", "create", "--network", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--entrypoint", "/bin/false", docker_id], text=True).strip()
        try:
            require(subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}",
                container], text=True).strip() == docker_id, "Container image mismatch")
            subprocess.run(["docker", "export", "-o", str(rootfs), container], check=True)
            with filesystem(rootfs) as (tar, _, status):
                records = package_status(tar, status, names)
                # Any state other than explicitly absent/config-only is unsafe.
                return {name for name, record in records.items()
                        if record.get("Status", "").split()[-1:] not in (["not-installed"], ["config-files"])}
        finally:
            subprocess.run(["docker", "rm", "-v", container], check=True)


def main():
    parser = argparse.ArgumentParser()
    for name in ("report", "directory", "key", "image", "variant", "output", "audit", "archive", "docker_id"):
        parser.add_argument(name)
    a = parser.parse_args()
    report = json.loads(Path(a.report).read_text())
    require(report["Metadata"]["ImageID"] == a.image, "Report identity mismatch")
    documents = load_documents(Path(a.directory), a.key)
    today = datetime.now(timezone.utc).date()
    root = Path(__file__).resolve().parents[1]
    names = {name for _, _, doc in documents for s, _ in statements(doc, root, today)
             for name in s["absent_packages"]}
    installed = installed_packages(a.archive, a.docker_id, a.image, names) if documents else set()
    report, audit = filter_documents(report, documents, installed, a.variant, root, today)
    for path, data in ((a.output, report), (a.audit, audit)):
        with Path(path).open("x") as f:
            json.dump(data, f)


if __name__ == "__main__":
    main()
