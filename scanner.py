import argparse, json, re, subprocess, time, ipaddress
from datetime import datetime, timezone
from scanner_v01 import host, HYBRID_SSH

VERSION = "0.2.0"
GROUPS = ("X25519MLKEM768","X448MLKEM1024","SecP256r1MLKEM768","SecP384r1MLKEM1024","X25519","P-256")

def run(args, timeout=12):
    start=time.monotonic()
    try:
        p=subprocess.run(args,input="",capture_output=True,text=True,timeout=timeout)
        result={"exit":p.returncode,"output":p.stdout+p.stderr}
    except (OSError,subprocess.TimeoutExpired) as e:
        result={"exit":None,"output":str(e)}
    result["elapsed_ms"]=round((time.monotonic()-start)*1000,2)
    return result

def match(pattern, text):
    m=re.search(pattern,text,re.M)
    return m.group(1) if m else None

def probe(args, group=None):
    r=run(args+(["-groups",group] if group else []))
    out=r["output"]
    negotiated=match(r"Negotiated TLS1\.3 group: (\S+)",out) or match(r"(?:Server|Peer) Temp Key: (\w+)",out)
    established=r["exit"]==0 and "CONNECTION ESTABLISHED" in out and "TLSv1.3" in out
    unsupported=bool(re.search(r"cannot be set|unknown group|invalid group|group.*not supported",out,re.I))
    status="verified" if established and (not group or negotiated==group or (group=="P-256" and negotiated=="ECDH")) else "scanner_unsupported" if unsupported else "handshake_failed" if "alert handshake failure" in out else "unknown"
    return {"requested_group":group,"negotiated_group":negotiated,"status":status,"established":established,"evidence":r}

def tls_scan(target,port,openssl="openssl",server_name=None):
    name=server_name or target
    endpoint=f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
    args=[openssl,"s_client","-connect",endpoint,"-servername",name,"-tls1_3","-brief"]
    baseline=probe(args)
    groups=[probe(args,g) for g in GROUPS]
    try:
        ipaddress.ip_address(name)
        verify=["-verify_ip",name]
    except ValueError:
        verify=["-verify_hostname",name]
    trust=run(args+verify+["-verify_return_error"])
    cert=run([openssl,"s_client","-connect",endpoint,"-servername",name,"-showcerts"])
    pem=match(r"(-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----)",cert["output"])
    details={}
    if pem:
        p=subprocess.run([openssl,"x509","-noout","-subject","-issuer","-dates","-fingerprint","-sha256","-ext","subjectAltName"],input=pem,text=True,capture_output=True,timeout=10)
        details={"output":p.stdout+p.stderr,"exit":p.returncode}
    hybrid=[g["requested_group"] for g in groups[:4] if g["status"]=="verified"]
    classical=[g["requested_group"] for g in groups[4:] if g["status"]=="verified"]
    return {"baseline":baseline,"groups":groups,"verified_hybrid_groups":hybrid,"verified_classical_groups":classical,"certificate":{"trust_verified":trust["exit"]==0 and "CONNECTION ESTABLISHED" in trust["output"],"verification":trust,"details":details},"readiness":{"hybrid_kex":"observed" if hybrid else "not_observed","classical_fallback":"observed" if classical else "unknown","crypto_agility":"not_assessed","numeric_score":None}}

def ssh_scan(target,port,known_hosts=None):
    args=["ssh","-F","/dev/null","-vv","-oBatchMode=yes","-oConnectTimeout=5","-oStrictHostKeyChecking=yes","-oUserKnownHostsFile="+(known_hosts or "/dev/null"),"-oGlobalKnownHostsFile=/dev/null","-oIdentityFile=none","-oIdentityAgent=none","-oPubkeyAuthentication=no","-oPasswordAuthentication=no","-oKbdInteractiveAuthentication=no","-oGSSAPIAuthentication=no","-oHostbasedAuthentication=no","-oPreferredAuthentications=none","-p",str(port),"--","qa-probe@"+target]
    r=run(args); out=r["output"]
    alg=match(r"debug1: kex: algorithm: (\S+)",out)
    peer=out.split("peer server KEXINIT proposal",1)[-1] if "peer server KEXINIT proposal" in out else ""
    offered=match(r"debug2: KEX algorithms: (.+)",peer)
    complete="SSH2_MSG_NEWKEYS received" in out and "is known and matches" in out
    return {"negotiated_kex":alg,"host_key_algorithm":match(r"debug1: kex: host key algorithm: (\S+)",out),"server_offered_kex":offered.split(",") if offered else [],"status":("hybrid_verified" if complete else "hybrid_selected") if alg in HYBRID_SSH else "classical_selected" if alg else "unknown","host_key_verified":complete,"user_authenticated":False,"evidence":r}

def main():
    p=argparse.ArgumentParser(description="Authorized targets only")
    p.add_argument("mode",choices=["host","tls","ssh"])
    p.add_argument("--target",default="localhost")
    p.add_argument("--port",type=int)
    p.add_argument("--server-name")
    p.add_argument("--known-hosts")
    p.add_argument("--openssl",default="openssl")
    a=p.parse_args()
    for name in (a.target,a.server_name):
        if name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}",name): p.error("invalid target/name")
    if a.port is not None and not 1<=a.port<=65535: p.error("invalid port")
    result=host() if a.mode=="host" else tls_scan(a.target,a.port or 443,a.openssl,a.server_name) if a.mode=="tls" else ssh_scan(a.target,a.port or 22,a.known_hosts)
    print(json.dumps({"version":VERSION,"timestamp":datetime.now(timezone.utc).isoformat(),"mode":a.mode,"target":a.target,"result":result},indent=2))

if __name__=="__main__": main()
