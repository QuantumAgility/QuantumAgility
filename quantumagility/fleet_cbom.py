"""Offline multi-endpoint inventory and observation drift."""
from .cbom import inventory, risk
from evidence_bundle import canonical

def aggregate(reports):
    if not isinstance(reports,list) or not 1 <= len(reports) <= 1000:
        raise ValueError("expected 1–1000 reports")
    endpoints = {}
    for report in reports:
        item = inventory(report)
        e = item["endpoint"]
        key = (e["target"],e["protocol"],e["port"],canonical(e["sni"]))
        if key in endpoints:
            raise ValueError("duplicate endpoint; select one snapshot explicitly")
        endpoints[key] = item
    assets = {}
    for item in endpoints.values():
        for asset in item["cryptographic_assets"]:
            entry = assets.setdefault(asset["id"],{"id":asset["id"],"algorithm":asset["algorithm"],"kind":asset["kind"],"risk_class":risk(asset),"endpoint_count":0})
            entry["endpoint_count"] += 1
    return {"schema":"qa-fleet-cbom-1","endpoint_count":len(endpoints),
            "endpoints":list(endpoints.values()),"algorithms":sorted(assets.values(),key=lambda a:a["id"]),
            "scope":"supplied snapshots only; source authenticity and freshness not verified"}

def compare(before, after):
    a,b = inventory(before),inventory(after)
    fields = ("target","protocol","port","sni")
    if any(a["endpoint"][k]!=b["endpoint"][k] for k in fields):
        raise ValueError("endpoint mismatch")
    old,new = ({x["id"]:x for x in c["cryptographic_assets"]} for c in (a,b))
    return {"schema":"qa-cbom-drift-1","before_sha256":a["source_sha256"],"after_sha256":b["source_sha256"],
            "added":[new[k] for k in sorted(new.keys()-old.keys())],
            "no_longer_observed":[old[k] for k in sorted(old.keys()-new.keys())],
            "changed":[{"before":old[k],"after":new[k]} for k in sorted(old.keys()&new.keys()) if old[k]!=new[k]],
            "identity_changed":a["identity"]!=b["identity"],
            "scope":"observation differences; absence is not proof of removal"}
