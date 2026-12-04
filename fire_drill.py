"""Isolated TLS algorithm switch / rollback drill. Local lab only; no production mutation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

DEFAULT_GROUPS = ("X25519", "X25519MLKEM768")

def command(argv, *, timeout=15, cwd=None):
    begin=time.monotonic()
    try:
        result=subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                              stdin=subprocess.DEVNULL)
        return {"exit":result.returncode,"output":(result.stdout+result.stderr)[-6000:],
                "elapsed_ms":round((time.monotonic()-begin)*1000,2)}
    except (subprocess.TimeoutExpired,OSError) as e:
        return {"exit":None,"output":str(e),"elapsed_ms":round((time.monotonic()-begin)*1000,2)}

def free_loopback_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def ready_on(port):
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1",port))==0

def wait_ready(proc, port, timeout=5):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if proc.poll() is not None:
            return False
        if ready_on(port):
            return True
        time.sleep(0.08)
    return False

def probe(port, group):
    argv=["openssl","s_client","-connect",f"127.0.0.1:{port}","-servername","localhost",
          "-tls1_3","-groups",group,"-brief"]
    r=command(argv,timeout=8)
    negotiated=re.search(r"Negotiated TLS1\.3 group: (\S+)",r["output"])
    if negotiated:
        selected=negotiated.group(1)
    else:
        classic=re.search(r"(?:Server|Peer) Temp Key: (X25519),",r["output"])
        selected=classic.group(1) if classic else None
    return {"requested":group,"negotiated":selected,"success":r["exit"]==0
            and "CONNECTION ESTABLISHED" in r["output"] and selected==group,
            "elapsed_ms":r["elapsed_ms"],
            "reason":None if selected==group else "handshake_failed_or_group_mismatch"}

def start_tls_server(cert,key,group,port):
    argv=["openssl","s_server","-accept",f"127.0.0.1:{port}","-cert",cert,
          "-key",key,"-tls1_3","-groups",group,"-quiet","-www"]
    return subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,start_new_session=True)

def stop_server(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)

def stage(cert,key,group,port):
    started=time.monotonic()
    proc=start_tls_server(cert,key,group,port)
    if not wait_ready(proc,port):
        stop_server(proc)
        return None, {"group":group,"started":False}
    return proc, {"group":group,"started":True,
                  "startup_ms":round((time.monotonic()-started)*1000,2)}

def drill(baseline="X25519",migration="X25519MLKEM768"):
    if baseline not in DEFAULT_GROUPS or migration not in DEFAULT_GROUPS or baseline==migration:
        raise ValueError("Use distinct allowlisted groups")
    with tempfile.TemporaryDirectory(prefix="quantumagility-drill-") as temp:
        cert=str(Path(temp)/"test-cert.pem")
        key=str(Path(temp)/"test-key.pem")
        generated=command(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                          "-subj","/CN=localhost","-keyout",key,"-out",cert,"-days","1"],timeout=15)
        if generated["exit"]!=0:
            raise RuntimeError("Test certificate creation failed: "+generated["output"][-500:])
        os.chmod(key,0o600)
        snapshot={"baseline_group":baseline,"certificate_sha256":hashlib.sha256(Path(cert).read_bytes()).hexdigest(),
                  "scope":"ephemeral loopback process; never production"}
        phases=[]
        all_passed=True
        for label,group in (("baseline",baseline),("migration",migration),("rollback",baseline)):
            port=free_loopback_port()
            proc,metadata=stage(cert,key,group,port)
            if proc is None:
                phases.append({"phase":label,**metadata})
                all_passed=False
                break
            try:
                good=probe(port,group)
                other=probe(port,baseline if group==migration else migration)
                phases.append({"phase":label,**metadata,"positive_probe":good,
                               "negative_probe":other,
                               "passed":good["success"] and not other["success"]})
                if not phases[-1]["passed"]:
                    all_passed=False
                    break
            finally:stop_server(proc)
        elapsed=sum(p.get("startup_ms",0) for p in phases)
        return {"drill_version":"0.4.0","timestamp":datetime.now(timezone.utc).isoformat(),
                "snapshot":snapshot,"phases":phases,"passed":all_passed and len(phases)==3,
                "observed_phase_startup_ms_total":round(elapsed,2),
                "tested_in_isolated_lab":True,
                "production_migration_verified":False,
                "production_rollback_verified":False,
                "limitations":["Test certificate is intentionally self-signed and RSA-based.",
                               "Timing measures ephemeral lab process startup, not deployment time.",
                               "No production configuration, dependency, or rollback was tested."]}

def main():
    parser=argparse.ArgumentParser(description="Loopback-only ephemeral TLS drill")
    parser.add_argument("--baseline",choices=DEFAULT_GROUPS,default=DEFAULT_GROUPS[0])
    parser.add_argument("--migration",choices=DEFAULT_GROUPS,default=DEFAULT_GROUPS[1])
    args=parser.parse_args()
    print(json.dumps(drill(args.baseline,args.migration),indent=2))
if __name__=="__main__":
    main()
