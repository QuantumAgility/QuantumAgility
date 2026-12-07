"""Configuration-file migration on a disposable loopback TLS service."""
import hashlib
import os
import subprocess
import tempfile
import time
from pathlib import Path
from fire_drill import command, free_loopback_port, wait_ready, stop_server, probe

def config(group):
    if group not in ("X25519", "X25519MLKEM768"):
        raise ValueError("unsupported group")
    return ("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = defaults\n[defaults]\nGroups = "+group+"\nMinProtocol = TLSv1.3\n").encode()

def replace(path, data):
    temp = path.with_suffix(".new")
    temp.write_bytes(data)
    os.replace(temp, path)

def drill():
    with tempfile.TemporaryDirectory(prefix="qa-config-") as tmp:
        d = Path(tmp)
        cert, key, cfg = (d/n for n in ("cert.pem","key.pem","openssl.cnf"))
        if command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",str(key),"-out",str(cert),"-days","1"])["exit"] != 0:
            raise RuntimeError("certificate generation failed")
        baseline = config("X25519")
        replace(cfg, baseline)
        port = free_loopback_port()
        phases = []
        def run(label, group, data):
            start = time.monotonic()
            replace(cfg, data)
            proc = subprocess.Popen(["openssl","s_server","-accept",f"127.0.0.1:{port}","-cert",str(cert),"-key",str(key),"-quiet","-www"], env={**os.environ,"OPENSSL_CONF":str(cfg)}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                ready = wait_ready(proc, port)
                startup = round((time.monotonic()-start)*1000,2)
                positive = probe(port, group) if ready else {}
                negative = probe(port, "X25519" if group != "X25519" else "X25519MLKEM768") if ready else {}
                phases.append({"phase":label,"config_sha256":hashlib.sha256(cfg.read_bytes()).hexdigest(),"restart_ready_ms":startup,"positive":positive,"negative":negative,"passed":bool(ready and positive.get("success") and not negative.get("success"))})
            finally:
                stop_server(proc)
        try:
            run("baseline","X25519",baseline)
            if phases[-1]["passed"]:
                run("migration","X25519MLKEM768",config("X25519MLKEM768"))
        finally:
            replace(cfg, baseline)
            run("rollback","X25519",baseline)
        restored = cfg.read_bytes() == baseline
        return {"phases":phases,"configuration_restored":restored,"passed":restored and len(phases)==3 and all(p["passed"] for p in phases),"scope":"disposable loopback lab; restart readiness is not measured production downtime","production_migration_verified":False,"production_rollback_verified":False}
