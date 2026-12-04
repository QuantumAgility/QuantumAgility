"""Controlled loopback scanner validation; not independent cryptographic certification."""
import json, tempfile, hashlib, subprocess
from pathlib import Path
from datetime import datetime, timezone
from scanner import tls_scan, VERSION
from fire_drill import command, free_loopback_port, wait_ready, stop_server

CASES = (("classical-only","X25519",False,True),
         ("hybrid-only","X25519MLKEM768",True,False),
         ("mixed","X25519MLKEM768:X25519",True,True))

def validate(repeats=3):
    if not 1 <= repeats <= 5: raise ValueError("repeats must be 1..5")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="qa-validation-") as tmp:
        cert=str(Path(tmp)/"cert.pem"); key=str(Path(tmp)/"key.pem")
        generated=command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",key,"-out",cert,"-days","1"])
        if generated["exit"]!=0: raise RuntimeError("certificate generation failed")
        for name,groups,hybrid,classic in CASES:
            for repeat in range(repeats):
                port=free_loopback_port()
                argv=["openssl","s_server","-accept",f"127.0.0.1:{port}","-cert",cert,"-key",key,"-tls1_3","-groups",groups,"-quiet","-www"]
                expected={"hybrid":hybrid,"classical":classic,"trust":False}
                row={"case":name,"repeat":repeat+1,"configured_groups":groups,"expected":expected}
                proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    if not wait_ready(proc,port): raise RuntimeError("fixture not ready")
                    evidence=tls_scan("127.0.0.1",port,server_name="localhost")
                    observed={"hybrid":bool(evidence["verified_hybrid_groups"]),"classical":bool(evidence["verified_classical_groups"]),"trust":evidence["certificate"]["trust_verified"]}
                    row.update(observed=observed,evidence=evidence,status="PASS" if observed==expected else "FAIL")
                    if not evidence["baseline"]["established"]: row["status"]="INCONCLUSIVE"
                except Exception as exc:
                    row.update(status="INCONCLUSIVE",error=type(exc).__name__)
                finally: stop_server(proc)
                rows.append(row)
    counts={s:sum(r["status"]==s for r in rows) for s in ("PASS","FAIL","INCONCLUSIVE")}
    return {"validation_version":"0.10.0","scanner_version":VERSION,"timestamp":datetime.now(timezone.utc).isoformat(),"openssl":command(["openssl","version"])["output"].strip(),"cases":rows,"counts":counts,"limitations":["Same OpenSSL implementation on client and server; not independent verification.","Negative observations are limited to configured fixture and tested groups.","Self-signed certificate only; no full PKIX validation.","Small controlled sample; not a population accuracy estimate."]}

if __name__=="__main__":
    print(json.dumps(validate(),indent=2))
