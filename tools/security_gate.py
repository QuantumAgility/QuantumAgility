"""Fail closed on new high findings or any critical; no unsigned VEX exceptions."""
import collections
import datetime
import json
import sys
from pathlib import Path

def check(report, baseline):
    if datetime.date.today() >= datetime.date.fromisoformat(baseline["expires"]):
        raise ValueError("High baseline expired")
    if report["SchemaVersion"] != 2 or not report["Metadata"]["ImageID"] or not report["Results"]:
        raise ValueError("Invalid image scan")
    if any(len(x) != 5 or x[3] != "HIGH" for x in baseline["high"]):
        raise ValueError("Invalid high baseline")
    allowed = collections.Counter(tuple(x) for x in baseline["high"])
    actual = collections.Counter()
    for result in report["Results"]:
        for v in (result.get("Vulnerabilities") or []):
            if v["Severity"] in ("HIGH", "CRITICAL"):
                actual[(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
                        v["Severity"], v["PkgIdentifier"]["PURL"])] += 1
    return actual - allowed

if __name__ == "__main__":
    findings = check(json.loads(Path(sys.argv[1]).read_text()),
                     json.loads(Path(sys.argv[2]).read_text()))
    for key, count in sorted(findings.items()):
        print(count, *key)
    sys.exit(bool(findings))
