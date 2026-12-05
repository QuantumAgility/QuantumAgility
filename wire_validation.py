"""Cross-implementation TLS fixture validation; loopback only."""
import json, subprocess, tempfile
from pathlib import Path
from datetime import datetime, timezone
from fire_drill import command, free_loopback_port, wait_ready, stop_server
from scanner import probe
from validation_lab import CASES
from wire_verify import Capture, classify, GROUPS
from strict_json import strict_loads
from boundedproc import run_bounded

def go_probe(port,group):
    """go-probe çıktısını boyut ve süre sınırıyla çalıştırır, katı JSON olarak çözer."""
    p=run_bounded(["go-probe",str(port),group],timeout=10,max_bytes=1024*1024)
    if p.returncode!=0: raise subprocess.CalledProcessError(p.returncode,["go-probe"])
    return strict_loads(p.stdout)

def validate():
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        cert=str(Path(tmp)/"cert.pem"); key=str(Path(tmp)/"key.pem")
        if command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",key,"-out",cert,"-days","1"])["exit"]!=0:
            raise RuntimeError("fixture certificate failed")
        for name,groups,hybrid,classic in CASES:
            port=free_loopback_port()
            proc=subprocess.Popen(["openssl","s_server","-accept",f"127.0.0.1:{port}","-cert",cert,"-key",key,"-tls1_3","-groups",groups,"-quiet","-www"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                if not wait_ready(proc,port): raise RuntimeError("fixture unavailable")
                for group,expected in (("X25519",classic),("X25519MLKEM768",hybrid)):
                    with Capture(port) as ca:
                        a=probe(["openssl","s_client","-connect",f"127.0.0.1:{ca.port}","-tls1_3","-brief"],group)
                    with Capture(port) as cb:
                        b=go_probe(cb.port,group)
                    wa,wb=ca.evidence(),cb.evidence()
                    gid=next(k for k,v in GROUPS.items() if v==group)
                    wire=[classify(w,gid,expected) for w in (wa,wb)]
                    av=True if a["status"]=="verified" else False if a["status"]=="handshake_failed" else None
                    bv=True if b["success"] else False if "handshake failure" in b.get("error","") else None
                    status="INCONCLUSIVE" if None in (av,bv) else "PASS" if av==bv==expected else "FAIL"
                    status="FAIL" if "FAIL" in wire or status=="FAIL" else "INCONCLUSIVE" if "INCONCLUSIVE" in wire or status=="INCONCLUSIVE" else "PASS"
                    rows.append({"wire_status":wire,"wire_openssl":wa,"wire_go":wb,"fixture":name,"group":group,"expected":expected,"openssl":a,"go":b,"status":status})
            finally: stop_server(proc)
    return {"version":"0.12.0","timestamp":datetime.now(timezone.utc).isoformat(),"counts":{s:sum(r["status"]==s for r in rows) for s in ("PASS","FAIL","INCONCLUSIVE")},"cases":rows,"limitations":["Independent client implementations, shared OpenSSL server fixture.","Wire capture observes plaintext Hello and alerts, not encrypted Finished or certificate trust.","Certificate trust intentionally disabled for Go fixture.","Not independent third-party certification."]}
if __name__=="__main__": print(json.dumps(validate(),indent=2))
