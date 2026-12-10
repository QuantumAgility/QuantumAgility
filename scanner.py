import argparse, json, os, re, subprocess, time, ipaddress
from datetime import datetime, timezone
from scanner_v01 import host, HYBRID_SSH
from sni import SNIError, normalize_server_name
from boundedproc import OutputLimitExceeded, ReaderError, diagnostic_text, run_bounded

VERSION = "0.2.0"
GROUPS = ("X25519MLKEM768","X448MLKEM1024","SecP256r1MLKEM768","SecP384r1MLKEM1024","X25519","P-256")

# Uzak sunucu çıktıyı etkileyebilir (banner, sertifika zinciri); her komut için sınır
MAX_COMMAND_OUTPUT=1024*1024

def remaining(deadline, timeout):
    """Komut zaman aşımını ortak monotonic deadline ile sınırlar; deadline yoksa timeout aynen döner."""
    if deadline is None:
        return timeout
    return min(timeout, deadline-time.monotonic())

def run(args, timeout=12, env=None, deadline=None, cancel=None):
    start=time.monotonic()
    budget=remaining(deadline,timeout)
    if budget<=0:
        # Ortak süre doldu: komut hiç başlatılmaz, evidence'ta açıkça işaretlenir
        return {"exit":None,"output":"probe deadline exceeded","elapsed_ms":0.0}
    try:
        p=run_bounded(args,input="",timeout=budget,max_bytes=MAX_COMMAND_OUTPUT,env=env,cancel=cancel)
        # openssl/ssh çıktısı tanılama metnidir; geçersiz UTF-8 değiştirilir ve bu durum ayrıca işaretlenir
        text,valid=diagnostic_text(p.stdout+p.stderr)
        result={"exit":p.returncode,"output":text,"output_utf8_valid":valid}
    except OutputLimitExceeded:
        result={"exit":None,"output":f"output limit exceeded ({MAX_COMMAND_OUTPUT} bytes)"}
    except ReaderError:
        result={"exit":None,"output":"output could not be read"}
    except (OSError,subprocess.TimeoutExpired) as e:
        result={"exit":None,"output":str(e)}
    result["elapsed_ms"]=round((time.monotonic()-start)*1000,2)
    return result

def match(pattern, text):
    m=re.search(pattern,text,re.M)
    return m.group(1) if m else None

def probe(args, group=None, deadline=None, cancel=None):
    r=run(args+(["-groups",group] if group else []),deadline=deadline,cancel=cancel)
    out=r["output"]
    negotiated=match(r"Negotiated TLS1\.3 group: (\S+)",out) or match(r"(?:Server|Peer) Temp Key: (\w+)",out)
    established=r["exit"]==0 and "CONNECTION ESTABLISHED" in out and "TLSv1.3" in out
    unsupported=bool(re.search(r"cannot be set|unknown group|invalid group|group.*not supported",out,re.I))
    status="verified" if established and (not group or negotiated==group or (group=="P-256" and negotiated=="ECDH")) else "scanner_unsupported" if unsupported else "handshake_failed" if "alert handshake failure" in out else "unknown"
    return {"requested_group":group,"negotiated_group":negotiated,"status":status,"established":established,"evidence":r}

def tls_client_args(target,port,server_name=None,openssl="openssl"):
    """s_client argümanlarını ve gönderilecek SNI'ı döndürür.

    SNI yalnızca açıkça verilmiş ve doğrulanmış bir hostname ise gönderilir. Hedef adres
    (pinlenmiş IP dahil) hiçbir zaman otomatik olarak SNI'a dönüştürülmez (RFC 6066 §3).
    """
    sni=normalize_server_name(server_name)
    endpoint=f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
    name_args=["-servername",sni] if sni else ["-noservername"]
    return [openssl,"s_client","-connect",endpoint,*name_args],sni

def tls_scan(target,port,openssl="openssl",server_name=None,deadline=None,cancel=None):
    base,sni=tls_client_args(target,port,server_name,openssl)
    args=base+["-tls1_3","-brief"]
    baseline=probe(args,deadline=deadline,cancel=cancel)
    groups=[probe(args,g,deadline=deadline,cancel=cancel) for g in GROUPS]
    # Sertifika adı SNI varsa ona, yoksa bağlanılan adrese (IP veya hostname) göre doğrulanır
    if sni:
        verify=["-verify_hostname",sni]
    else:
        try:
            ipaddress.ip_address(target)
            verify=["-verify_ip",target]
        except ValueError:
            verify=["-verify_hostname",target]
    trust=run(args+verify+["-verify_return_error"],deadline=deadline,cancel=cancel)
    cert=run(base+["-showcerts"],deadline=deadline,cancel=cancel)
    pem=match(r"(-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----)",cert["output"])
    details={}
    if pem:
        # Yerel x509 çözümlemesi de süreç grubu, çıktı sınırı ve ortak deadline altında çalışır
        budget=remaining(deadline,10)
        if budget>0:
            try:
                p=run_bounded([openssl,"x509","-noout","-subject","-issuer","-dates","-fingerprint","-sha256","-ext","subjectAltName"],input=pem.encode("ascii","replace"),timeout=budget,max_bytes=MAX_COMMAND_OUTPUT,cancel=cancel)
                details={"output":diagnostic_text(p.stdout+p.stderr)[0],"exit":p.returncode}
            except (OutputLimitExceeded,ReaderError,OSError,subprocess.TimeoutExpired):
                details={"output":"certificate details unavailable","exit":None}
        else:
            details={"output":"probe deadline exceeded","exit":None}
    hybrid=[g["requested_group"] for g in groups[:4] if g["status"]=="verified"]
    classical=[g["requested_group"] for g in groups[4:] if g["status"]=="verified"]
    return {"sni":{"sent":sni is not None,"server_name":sni},"baseline":baseline,"groups":groups,"verified_hybrid_groups":hybrid,"verified_classical_groups":classical,"certificate":{"trust_verified":trust["exit"]==0 and "CONNECTION ESTABLISHED" in trust["output"],"verification":trust,"details":details},"readiness":{"hybrid_kex":"observed" if hybrid else "not_observed","classical_fallback":"observed" if classical else "unknown","crypto_agility":"not_assessed","numeric_score":None}}

# Kullanıcı yapılandırması, agent, anahtar ve parola kullanılmaz; host key otomatik güncellenmez
SSH_OPTIONS=["-F","/dev/null","-vv","-oBatchMode=yes","-oConnectTimeout=5",
    "-oStrictHostKeyChecking=yes","-oGlobalKnownHostsFile=/dev/null","-oUpdateHostKeys=no","-oVerifyHostKeyDNS=no",
    "-oKnownHostsCommand=none","-oCheckHostIP=no","-oCanonicalizeHostname=no",
    "-oIdentityFile=none","-oIdentitiesOnly=yes","-oIdentityAgent=none","-oAddKeysToAgent=no","-oForwardAgent=no",
    "-oPubkeyAuthentication=no","-oPasswordAuthentication=no","-oKbdInteractiveAuthentication=no",
    "-oGSSAPIAuthentication=no","-oHostbasedAuthentication=no","-oPreferredAuthentications=none",
    "-oControlMaster=no","-oControlPath=none","-oClearAllForwardings=yes","-oPermitLocalCommand=no"]

def ssh_args(target,port,known_hosts=None):
    return ["ssh",*SSH_OPTIONS,"-oUserKnownHostsFile="+(known_hosts or "/dev/null"),"-p",str(port),"--","qa-probe@"+target]

def host_key_status(out):
    """OpenSSH çıktısından host key sonucunu sınıflandırır."""
    if "is known and matches" in out: return "verified"
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in out: return "mismatch"
    if re.search(r"No \S+ host key is known for",out): return "unknown_host"
    if "Host key verification failed" in out: return "rejected"
    return "not_observed"

def ssh_scan(target,port,known_hosts=None,deadline=None,cancel=None):
    # SSH_AUTH_SOCK alt süreçten çıkarılır; IdentityAgent=none ile birlikte agent erişimi kapatılır
    env={k:v for k,v in os.environ.items() if k!="SSH_AUTH_SOCK"}
    r=run(ssh_args(target,port,known_hosts),env=env,deadline=deadline,cancel=cancel); out=r["output"]
    alg=match(r"debug1: kex: algorithm: (\S+)",out)
    peer=out.split("peer server KEXINIT proposal",1)[-1] if "peer server KEXINIT proposal" in out else ""
    offered=match(r"debug2: KEX algorithms: (.+)",peer)
    status=host_key_status(out)
    complete="SSH2_MSG_NEWKEYS received" in out and status=="verified"
    authenticated="Authenticated to" in out
    return {"negotiated_kex":alg,"host_key_algorithm":match(r"debug1: kex: host key algorithm: (\S+)",out),"server_offered_kex":[x.strip() for x in offered.split(",") if x.strip()] if offered else [],"status":("hybrid_verified" if complete else "hybrid_selected") if alg in HYBRID_SSH else "classical_selected" if alg else "unknown","host_key_status":status,"host_key_verified":complete,"user_authenticated":authenticated,"evidence":r}

def validate_target(value):
    """Hedef bir IP adresi veya SNI kurallarına uyan bir hostname olmalıdır."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        name=normalize_server_name(value)
        if name is None: raise SNIError("target is required")
        return name

def managed_check(target,port,policy_path,allow_private,expected_sha256=None):
    """Managed modda hedefi ağ politikasına göre bağlantıdan önce yeniden doğrular.

    expected_sha256 verildiğinde, worker'ın kullandığı politika ile burada okunan dosya aynı olmalıdır;
    arada değişmişse tarama yapılmaz.
    """
    from netpolicy import NetworkPolicyError, load_policy, check_target, policy_record
    policy=load_policy(policy_path)
    if expected_sha256 is not None and policy.sha256!=expected_sha256:
        raise NetworkPolicyError("network policy changed between authorization check and scan")
    decision=check_target(target,port,policy,allow_private=allow_private)
    return {**policy_record(policy),"address_class":decision.category,"private_approved":allow_private}

def main():
    p=argparse.ArgumentParser(description="Authorized targets only")
    p.add_argument("mode",choices=["host","tls","ssh"])
    p.add_argument("--target",default="localhost")
    p.add_argument("--port",type=int)
    p.add_argument("--server-name")
    p.add_argument("--known-hosts")
    p.add_argument("--openssl",default="openssl")
    # Managed mod: worker tarafından verilir; politika bağlantıdan önce uygulanır
    p.add_argument("--network-policy",help="managed mode: enforce this network policy before connecting")
    p.add_argument("--allow-private",action="store_true",help="managed mode: private target has an explicit approval")
    p.add_argument("--network-policy-sha256",help="managed mode: expected SHA-256 of the policy file")
    a=p.parse_args()
    try:
        a.target=validate_target(a.target)
        a.server_name=normalize_server_name(a.server_name)
    except SNIError as exc:
        p.error(f"invalid target/name: {exc}")
    if a.port is not None and not 1<=a.port<=65535: p.error("invalid port")
    port=a.port or (443 if a.mode=="tls" else 22)
    # Worker ortamında politika olmadan çalışmak yasaktır (fail-closed)
    if os.environ.get("QA_SCANNER_WORKER")=="1" and a.mode!="host" and not (a.network_policy and a.network_policy_sha256):
        p.error("managed scanner worker requires --network-policy and --network-policy-sha256")
    if a.allow_private and not a.network_policy: p.error("--allow-private requires --network-policy")
    context={"execution_context":"standalone","network_policy":None}
    if a.network_policy and a.mode!="host":
        from netpolicy import NetworkPolicyError, TargetDenied
        try:
            context={"execution_context":"managed","network_policy":managed_check(a.target,port,a.network_policy,a.allow_private,a.network_policy_sha256)}
        except (NetworkPolicyError,TargetDenied) as exc:
            p.error(f"target denied by network policy: {exc}")
    result=host() if a.mode=="host" else tls_scan(a.target,port,a.openssl,a.server_name) if a.mode=="tls" else ssh_scan(a.target,port,a.known_hosts)
    print(json.dumps({"version":VERSION,"timestamp":datetime.now(timezone.utc).isoformat(),"mode":a.mode,"target":a.target,**({"port":port} if a.mode!="host" else {}),**context,"result":result},indent=2))

if __name__=="__main__": main()
