"""Offline signed wire evidence bundles. Trust the signer out of band."""
import argparse, base64, hashlib, json, subprocess, tempfile, os
from strict_json import strict_loads
from pathlib import Path
from datetime import datetime, timezone
from wire_verify import parse, classify, GROUPS, LIMIT
from validation_lab import CASES

def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def read(p):
    with open(p,"rb") as f:
        b=f.read(8*1024*1024+1)
    if len(b)>8*1024*1024: raise ValueError("file too large")
    return b
def crypto(args):
    return subprocess.run(["openssl",*args],capture_output=True,check=True,timeout=15).stdout
def replay(report):
    if report.get("version")!="0.12.0": raise ValueError("unsupported report")
    expected_cases={(n,g):v for n,_,h,c in CASES for g,v in (("X25519",c),("X25519MLKEM768",h))}
    seen=set(); results=[]
    for row in report["cases"]:
        k=(row["fixture"],row["group"])
        if k in seen or k not in expected_cases or row["expected"] is not expected_cases[k]: raise ValueError("fixture mismatch")
        seen.add(k); statuses=[]
        for source in ("wire_openssl","wire_go"):
            w=row[source]; rebuilt={"complete":w["complete"],"capture_error":w["capture_error"]}
            for side in ("client","server"):
                original=w[side]; raw=base64.b64decode(original["base64"],validate=True)
                if len(raw)>LIMIT or sha(raw)!=original["sha256"]: raise ValueError("stream integrity")
                parsed=parse(raw,side=="server")
                if any(original[k]!=v for k,v in parsed.items()): raise ValueError("parsed evidence mismatch")
                rebuilt[side]=parsed
            statuses.append(classify(rebuilt,next(i for i,g in GROUPS.items() if g==row["group"]),row["expected"]))
        if statuses!=row["wire_status"]: raise ValueError("classification mismatch")
        results.append({"fixture":k[0],"group":k[1],"wire_status":statuses})
    if seen!=set(expected_cases): raise ValueError("missing cases")
    return results
def export(report_path,key,out,environment):
    raw=read(report_path); report=strict_loads(raw); replay(report)
    env=strict_loads(read(environment))
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"sig"
        pub=crypto(["pkey","-in",str(key),"-pubout","-outform","DER"])
        manifest={"schema":"qa-wire-bundle-1","created":datetime.now(timezone.utc).isoformat(),"report_sha256":sha(raw),"report_bytes":len(raw),"signer_sha256":sha(pub),"environment":env,"provenance":"retrospective_export","signature_algorithm":"Ed25519"}
        msg.write_bytes(canonical(manifest))
        crypto(["pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(msg),"-out",str(sig)])
        bundle={"manifest":manifest,"report":base64.b64encode(raw).decode(),"signature":base64.b64encode(sig.read_bytes()).decode()}
        fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f: f.write(canonical(bundle))
def verify(path,pubkey):
    bundle=strict_loads(read(path)); m=bundle["manifest"]
    if m["schema"]!="qa-wire-bundle-1" or m["signature_algorithm"]!="Ed25519": raise ValueError("schema")
    pub=crypto(["pkey","-pubin","-in",str(pubkey),"-outform","DER"])
    if sha(pub)!=m["signer_sha256"]: raise ValueError("signer mismatch")
    raw=base64.b64decode(bundle["report"],validate=True)
    if len(raw)!=m["report_bytes"] or sha(raw)!=m["report_sha256"]: raise ValueError("report integrity")
    with tempfile.TemporaryDirectory() as tmp:
        msg=Path(tmp)/"manifest"; sig=Path(tmp)/"sig"
        msg.write_bytes(canonical(m)); sig.write_bytes(base64.b64decode(bundle["signature"],validate=True))
        crypto(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(pubkey),"-in",str(msg),"-sigfile",str(sig)])
    return {"signature_verified":True,"report_integrity":True,"wire_replay":replay(strict_loads(raw)),"signer_sha256":sha(pub),"limitations":["Signer trust requires an independently obtained public key.","Signature attests exported bytes, not original capture time or truth.","Replay checks wire classifications only, not encrypted handshake or client logs."]}
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="mode",required=True)
    e=sub.add_parser("export"); e.add_argument("report"); e.add_argument("key"); e.add_argument("output"); e.add_argument("environment")
    v=sub.add_parser("verify"); v.add_argument("bundle"); v.add_argument("public_key")
    a=p.parse_args()
    if a.mode=="export": export(a.report,a.key,a.output,a.environment)
    else: print(json.dumps(verify(a.bundle,a.public_key),indent=2))
if __name__=="__main__": main()
