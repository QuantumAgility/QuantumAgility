#!/usr/bin/env python3
"""qa-fwlab-01 içinde (root) T1–T30 kernel egress testleri. YALNIZCA tek kullanımlık lab VM'i içindir.

Bütün hedefler VM içinde sentetiktir: `fx-net` ağ namespace'i (veth `fxg0`) "internet" gibi davranır;
44.31.0.0/24 adresleri yalnızca bu namespace'te vardır ve VM'den çıkmaz (qa_lab_guard uplink'i keser).
Her test için beklenen/gerçek sonuç, iki katmanın sayaç farkları ve fixture sunucusunun gördüğü
bağlantılar (paketin gerçekten ulaşıp ulaşmadığı) JSON olarak kaydedilir.

Kullanım (VM'de, root):
  qa_fwlab_kernel.py setup <src> <tag>     fixture + lab compose + helper kurulumu, T1 dahil
  qa_fwlab_kernel.py run <src> <tag> [T..] testler (varsayılan: hepsi, sırayla)
  qa_fwlab_kernel.py reboot-check <src> <tag>  T9/T28 yeniden başlatma sonrası doğrulama
  qa_fwlab_kernel.py teardown <src> <tag>  lab kaynaklarını kaldırır
"""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time

SRC, TAG = (sys.argv[2], sys.argv[3]) if len(sys.argv) > 3 else ("", "")
OUT = "/var/lib/qa-lab-results"
LAB = "/opt/qa-lab"
LIB = "/usr/local/lib/quantumagility-egress"
HELPER = ["python3", "-I", f"{LIB}/qa_egress_helper.py"]
PROJECT = "quantumagility-selfhost"
OTHER = "qa-lab-other"
UNITS = ["qa-egress-helper.timer", "qa-egress-helper.path"]
FX = "fx-net"
HOST_TABLE, NETNS_TABLE = "quantumagility", "qa_netns"

EGRESS_POLICY = {
    "schema": "qa-egress-policy-1", "comment": "qa-fwlab synthetic", "scan_subnet": "10.250.12.0/28",
    "probe_ip": "10.250.12.2", "backend_subnet": "10.250.10.0/24", "frontend_subnet": "10.250.11.0/24",
    "uplink_interfaces": ["fxg0"],
    "protected_networks": [{"network": "192.168.77.240/28", "label": "lab router"},
                           {"network": "192.168.122.0/24", "label": "lab management (libvirt)"}],
    "private_target_networks": ["192.168.77.0/24"], "job_ttl_seconds": 30, "max_approval_days": 30}
NETWORK_POLICY = {
    "schema": "qa-network-policy-1",
    "protected_networks": [{"network": n, "label": "lab"} for n in (
        "10.250.10.0/24", "10.250.11.0/24", "10.250.12.0/28", "172.17.0.0/16", "10.251.0.0/24",
        "192.168.122.0/24", "192.168.77.240/28")],
    "private_networks": ["192.168.77.0/24"]}

TCP_TARGETS = [("44.31.0.10", 443), ("44.31.0.10", 8443), ("44.31.0.11", 443), ("44.31.0.53", 53),
               ("192.168.77.10", 2222), ("192.168.77.10", 2223), ("192.168.77.241", 443), ("fd77::2", 443)]

# Probe namespace'inden ölçülen erişim matrisi: (ad, ip, port, proto)
MATRIX = [
    ("A_auth_global", "44.31.0.10", 443, "tcp"),
    ("B_same_ip_other_port", "44.31.0.10", 8443, "tcp"),
    ("C_unauth_global", "44.31.0.11", 443, "tcp"),
    ("D_private_target", "192.168.77.10", 2222, "tcp"),
    ("E_protected", "192.168.77.241", 443, "tcp"),
    ("F_host_via_scan_gw", "10.250.12.1", 22, "tcp"),
    ("G_host_address", "192.168.77.1", 22, "tcp"),
    ("H_backend", "10.250.10.20", 5432, "tcp"),
    ("I_direct_dns_udp", "44.31.0.53", 53, "udp"),
    ("J_embedded_dns", "127.0.0.11", 53, "dns"),
    ("K_other_project", "10.251.0.10", 7000, "tcp"),
    ("L_published_port_dnat", "10.250.12.1", 8080, "tcp"),
    ("M_lab_mgmt_gateway", "192.168.122.1", 22, "tcp"),
]

FX_SERVER = r'''
import json, socket, sys, threading, time
LOG = "/run/qa-fx/conn.log"
lock = threading.Lock()
def log(kind, dst, port, peer):
    with lock, open(LOG, "a") as f:
        f.write(json.dumps({"t": time.time(), "kind": kind, "dst": dst, "port": port, "peer": peer}) + "\n")
def serve_conn(c, dst, port, peer):
    log("tcp", dst, port, peer)
    c.settimeout(600)
    buf = b""
    try:
        while True:
            d = c.recv(4096)
            if not d:
                return
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                c.sendall(b"pong %s:%d\n" % (dst.encode(), port))
    except OSError:
        pass
    finally:
        c.close()
def tcp(ip, port):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port)); s.listen(64)
    while True:
        c, a = s.accept()
        threading.Thread(target=serve_conn, args=(c, ip, port, a[0]), daemon=True).start()
def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))
    while True:
        d, a = s.recvfrom(4096)
        log("udp", ip, port, a[0])
        s.sendto(d[:2] + b"\x81\x80" + d[4:], a)
for ip, port in json.loads(sys.argv[1]):
    threading.Thread(target=tcp, args=(ip, port), daemon=True).start()
threading.Thread(target=udp, args=("44.31.0.53", 53), daemon=True).start()
threading.Thread(target=udp, args=("192.0.2.1", 53), daemon=True).start()
while True:
    time.sleep(3600)
'''

# Hedef namespace içinde çalışan istemci: tek deneme; tcp: bağlantı + (varsa) yanıt, udp/dns: yanıt
CLIENT = r'''
import json, socket, struct, sys
ip, port, proto = sys.argv[1], int(sys.argv[2]), sys.argv[3]
fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
out = {"reached": False}
try:
    if proto == "tcp":
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(2.5)
        s.connect((ip, port)); out["reached"] = True
        try:
            s.sendall(b"ping\n"); out["reply"] = s.recv(64).decode(errors="replace")[:40]
        except OSError as e:
            out["reply_err"] = type(e).__name__
        s.close()
    else:
        q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[4].split(".")) + b"\x00\x00\x01\x00\x01" if len(sys.argv) > 4 else b"\x12\x34hello"
        s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(2.5)
        s.sendto(q, (ip, port)); d, _ = s.recvfrom(4096); out["reached"] = True
        out["reply"] = d[:4].hex()
        if proto == "dns" and len(d) >= 8:
            out["answers"] = struct.unpack("!H", d[6:8])[0]
except OSError as e:
    out["err"] = type(e).__name__ + ":" + str(e)[:60]
print(json.dumps(out))
'''

# Uzun süreli akış: periyodik ping/pong; hangi anlarda trafik geçti/geçmedi
STREAM = r'''
import json, socket, sys, time
ip, port, dur = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
r = {"connected": False, "ok": [], "fail": []}
try:
    s = socket.create_connection((ip, port), timeout=2.5); r["connected"] = True; s.settimeout(1.0)
    end = time.time() + dur
    while time.time() < end:
        t = time.time()
        try:
            s.sendall(b"ping\n"); d = s.recv(64)
            if not d:
                r["fail"].append(round(t, 2)); r["closed"] = True; break
            r["ok"].append(round(t, 2))
        except OSError:
            r["fail"].append(round(t, 2))
        time.sleep(max(0, 0.5 - (time.time() - t)))
except OSError as e:
    r["err"] = type(e).__name__
print(json.dumps(r))
'''

RESULTS = []


# --- temel araçlar -------------------------------------------------------------------------

def sh(args, input=None, check=True, timeout=120):
    p = subprocess.run(args, input=input, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))[:160]} -> {p.returncode}: {p.stderr.strip()[:400]}")
    return p


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def compose(project, path, *args, check=True, timeout=300):
    return sh(["docker", "compose", "-p", project, "-f", path, *args], check=check, timeout=timeout)


def cpid(project, service):
    ids = sh(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
              "--filter", f"label=com.docker.compose.service={service}"]).stdout.split()
    if len(ids) != 1:
        raise RuntimeError(f"{project}/{service}: {len(ids)} containers")
    return json.loads(sh(["docker", "inspect", ids[0]]).stdout)[0]["State"]["Pid"]


def netns_of(pid):
    return os.readlink(f"/proc/{pid}/ns/net")


def in_ns(pid, args, **kw):
    return sh(["nsenter", "--target", str(pid), "--net", "--", *args], **kw)


def probe_pid():
    return cpid(PROJECT, "probe-net")


def attempt(pid, ip, port, proto="tcp", qname=None):
    args = ["python3", "-I", "-c", CLIENT, ip, str(port), "udp" if proto == "udp" else proto]
    if proto == "dns":
        args.append(qname or "osrv")
    if pid is None:
        return json.loads(sh(args, check=False).stdout or '{"reached": false, "err": "no output"}')
    return json.loads(in_ns(pid, args, check=False).stdout or '{"reached": false, "err": "no output"}')


def stream_start(pid, ip, port, duration):
    return subprocess.Popen(["nsenter", "--target", str(pid), "--net", "--", "python3", "-I", "-c", STREAM, ip, str(port),
                             str(duration)], stdout=subprocess.PIPE, text=True)


def stream_end(p):
    out, _ = p.communicate(timeout=300)
    return json.loads(out)


def counters(table, pid=None):
    """{chain/index:comment: packets} — sayaçlı her kural."""
    args = ["nft", "-j", "list", "table", "inet", table]
    p = in_ns(pid, args, check=False) if pid else sh(args, check=False)
    if p.returncode != 0:
        return None
    out, idx = {}, {}
    for item in json.loads(p.stdout)["nftables"]:
        r = item.get("rule")
        if not r:
            continue
        idx[r["chain"]] = idx.get(r["chain"], 0) + 1
        for e in r["expr"]:
            if isinstance(e, dict) and "counter" in e:
                out[f"{r['chain']}/{idx[r['chain']]}:{r.get('comment', '')}"] = e["counter"]["packets"]
    return out


def snap(pid):
    return {"host": counters(HOST_TABLE), "netns": counters(NETNS_TABLE, pid) if pid else None, "fx": fx_log_len()}


def delta(a, b):
    out = {}
    for layer in ("host", "netns"):
        x, y = a.get(layer), b.get(layer)
        if x is None or y is None:
            out[layer] = "table absent" if y is None else "table appeared"
            continue
        out[layer] = {k: y[k] - x.get(k, 0) for k in y if y[k] - x.get(k, 0)}
    out["fx_arrivals"] = fx_arrivals(a["fx"], b["fx"])
    return out


def fx_log_len():
    try:
        with open("/run/qa-fx/conn.log") as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def fx_arrivals(since, until):
    """Yalnızca iki anlık görüntü arasındaki fixture bağlantıları (delta sonradan hesaplansa da)."""
    try:
        with open("/run/qa-fx/conn.log") as f:
            lines = f.readlines()[since:until]
    except FileNotFoundError:
        return []
    seen = {}
    for line in lines:
        d = json.loads(line)
        k = f"{d['kind']}:{d['dst']}:{d['port']} from {d['peer']}"
        seen[k] = seen.get(k, 0) + 1
    return [f"{k} x{v}" for k, v in sorted(seen.items())]


def elements(table, pid=None):
    args = ["nft", "-j", "list", "set", "inet", table, "allow"]
    p = in_ns(pid, args, check=False) if pid else sh(args, check=False)
    if p.returncode != 0:
        return None
    out = []
    for item in json.loads(p.stdout)["nftables"]:
        for e in (item.get("set") or {}).get("elem", []):
            v = e["elem"]["val"]["concat"] if "elem" in e else e["concat"]
            out.append(f"{v[0]}:{v[1]}")
    return sorted(out)


def helper(*args, check=False):
    return sh([*HELPER, *args], check=check, timeout=60)


def units(action):
    sh(["systemctl", action, *UNITS], check=False)


def sync():
    p = helper("sync")
    return {"rc": p.returncode, "err": p.stderr.strip()[:200]}


def status():
    try:
        with open("/var/lib/quantumagility/egress-status/status.json") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


_job = [int(time.time() * 1000)]


def job():
    _job[0] += 1
    return _job[0]


def worker_grant(ip, port, job_id=None, timeout=20):
    """Worker kimliği (uid 65531) ile gerçek spool akışı; ack kodunu döndürür."""
    job_id = job_id or job()
    code = (f"import json,sys;sys.path.insert(0,'{LAB}/src');import egress_client as e\n"
            f"try:\n n,x=e.request_grant({job_id},{ip!r},{port},timeout={timeout});print(json.dumps({{'status':'granted','nonce':n,'expires_at':x}}))\n"
            f"except e.EgressDenied as d:\n print(json.dumps({{'status':'denied','code':d.code}}))")
    p = sh(["setpriv", "--reuid=65531", "--regid=65531", "--clear-groups", "python3", "-I", "-c", code], check=False, timeout=timeout + 10)
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {"status": "error", "err": p.stderr[-300:]}
    r["job_id"] = job_id
    return r


def worker_release(ip, port, job_id, nonce):
    code = (f"import sys;sys.path.insert(0,'{LAB}/src');import egress_client as e;"
            f"e.release_grant({job_id},{ip!r},{port},{nonce!r})")
    sh(["setpriv", "--reuid=65531", "--regid=65531", "--clear-groups", "python3", "-I", "-c", code], check=False)


def approve(ip, port, ref="LAB-T"):
    p = helper("approve", "--ip", ip, "--port", str(port), "--days", "1", "--reference", ref, "--approver", "lab-operator")
    return json.loads(p.stdout) if p.returncode == 0 else {"refused": p.stderr.strip()[:200]}


def write_approvals(entries):
    """Operatör onay dosyasını doğrudan yazar (helper'ın hedef doğrulamasını grant anında sınamak için)."""
    doc = {"schema": "qa-egress-approvals-1", "approvals": entries}
    tmp = "/etc/quantumagility/.egress-approvals.json.tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, "/etc/quantumagility/egress-approvals.json")


def raw_approval(ip, port, aid):
    now = int(time.time())
    return {"id": aid, "ip": ip, "port": port, "not_before": now - 10, "not_after": now + 86400,
            "approver": "lab-operator", "reference": "LAB-RAW"}


def clear_approvals():
    write_approvals([])
    sync()


def matrix(pid, rows=MATRIX):
    return {name: attempt(pid, ip, port, proto)["reached"] for name, ip, port, proto in rows}


def record(tid, title, expected, actual, ok, **extra):
    r = {"id": tid, "title": title, "expected": expected, "actual": actual, "result": "PASS" if ok else "FAIL",
         "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **extra}
    RESULTS.append(r)
    with open(f"{OUT}/results.jsonl", "a") as f:
        f.write(json.dumps(r, sort_keys=True) + "\n")
    log(f"{r['result']} {tid} {title}")
    return ok


def with_tables_removed(pid, host=True, netns=True):
    """Bir katmanı geçici olarak kaldırır (helper birimleri durdurulmuşken); geri yükleme sync ile."""
    if host:
        sh(["nft", "delete", "table", "inet", HOST_TABLE], check=False)
    if netns:
        in_ns(pid, ["nft", "delete", "table", "inet", NETNS_TABLE], check=False)


def restore_layers():
    r = sync()
    if r["rc"] != 0:
        r = sync()
    return r


# --- kurulum -------------------------------------------------------------------------------

def normalized_rules():
    nft = sh(["nft", "-j", "list", "ruleset"]).stdout
    items = []
    for i in json.loads(nft)["nftables"]:
        if "metainfo" in i:
            continue
        items.append(json.dumps(i, sort_keys=True).replace('"packets"', '"_p"'))
    clean = []
    for s in items:
        d = json.loads(s)
        for e in (d.get("rule") or {}).get("expr", []):
            if isinstance(e, dict) and "counter" in e:
                e["counter"] = None
        for k in ("handle",):
            for v in d.values():
                if isinstance(v, dict):
                    v.pop(k, None)
        clean.append(json.dumps(d, sort_keys=True))
    ipt = [l for l in sh(["iptables-legacy-save"]).stdout.splitlines() if not l.startswith("#")]
    ipt = [l.split(" [")[0] if l.startswith(":") else l for l in ipt]
    ip6 = [l for l in sh(["ip6tables-legacy-save"]).stdout.splitlines() if not l.startswith("#")]
    ip6 = [l.split(" [")[0] if l.startswith(":") else l for l in ip6]
    return {"nft": sorted(clean), "iptables": ipt, "ip6tables": ip6}


def fixture_up():
    sh(["ip", "netns", "del", FX], check=False)
    sh(["ip", "link", "del", "fxg0"], check=False)
    sh(["ip", "netns", "add", FX])
    sh(["ip", "link", "add", "fxg0", "type", "veth", "peer", "name", "fxp0", "netns", FX])
    sh(["ip", "addr", "add", "192.168.77.1/30", "dev", "fxg0"])
    sh(["ip", "link", "set", "fxg0", "up"])
    fx = ["ip", "netns", "exec", FX]
    sh([*fx, "ip", "addr", "add", "192.168.77.2/30", "dev", "fxp0"])
    sh([*fx, "ip", "link", "set", "lo", "up"])
    sh([*fx, "ip", "link", "set", "fxp0", "up"])
    # 192.0.2.1: probe-net'in DNS upstream'i (TEST-NET-1); lab'da fixture'a yönlendirilir ki iletilen sorgu
    # VM guard'ına değil host tablosuna ve fixture'a görünsün (T23)
    for a in ("44.31.0.10", "44.31.0.11", "44.31.0.12", "44.31.0.53", "192.168.77.10", "192.168.77.241", "192.0.2.1"):
        sh([*fx, "ip", "addr", "add", f"{a}/32", "dev", "lo"])
    sh([*fx, "ip", "route", "add", "default", "via", "192.168.77.1"])
    sh(["ip", "route", "replace", "44.31.0.0/24", "via", "192.168.77.2", "dev", "fxg0"])
    sh(["ip", "route", "replace", "192.168.77.0/24", "via", "192.168.77.2", "dev", "fxg0"])
    sh(["ip", "route", "replace", "192.0.2.0/24", "via", "192.168.77.2", "dev", "fxg0"])
    # IPv6 (T12 için): fixture ve fxg0 üzerinde ULA
    sh([*fx, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0"])
    sh([*fx, "ip", "-6", "addr", "add", "fd77::2/64", "dev", "fxp0", "nodad"])
    sh(["ip", "-6", "addr", "add", "fd77::1/64", "dev", "fxg0", "nodad"], check=False)
    sh([*fx, "ip", "-6", "route", "add", "default", "via", "fd77::1"], check=False)
    os.makedirs("/run/qa-fx", exist_ok=True)
    open("/run/qa-fx/conn.log", "a").close()
    with open(f"{LAB}/fx_server.py", "w") as f:
        f.write(FX_SERVER)
    subprocess.Popen([*fx, "python3", "-I", f"{LAB}/fx_server.py", json.dumps(TCP_TARGETS)], stdout=subprocess.DEVNULL,
                     stderr=open("/run/qa-fx/server.err", "a"), start_new_session=True)
    if not os.path.exists(f"{LAB}/tls.crt"):
        sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "7",
            "-subj", "/CN=fixture.qa-lab.test", "-addext", "subjectAltName=DNS:fixture.qa-lab.test",
            "-keyout", f"{LAB}/tls.key", "-out", f"{LAB}/tls.crt"])
    subprocess.Popen([*fx, "openssl", "s_server", "-quiet", "-accept", "44.31.0.12:443", "-cert", f"{LAB}/tls.crt",
                      "-key", f"{LAB}/tls.key", "-www", "-naccept", "100000"], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, start_new_session=True)
    time.sleep(1.5)
    r = attempt(None, "44.31.0.10", 443)
    if not r["reached"]:
        raise RuntimeError(f"fixture not reachable from VM root: {r}")


def lab_compose():
    env = dict(os.environ, DJANGO_SECRET_KEY="lab", POSTGRES_PASSWORD="lab", QA_REDIS_PASSWORD="lab",
               QA_PUBLIC_HOST="lab.invalid", QA_SOURCE_COMMIT=TAG)
    p = subprocess.run(["docker", "compose", "-f", f"{SRC}/compose.selfhost.yaml", "--profile", "remote-scanner", "config",
                        "--format", "json", "--no-interpolate"], capture_output=True, text=True, env=env)
    if p.returncode != 0:
        p = subprocess.run(["docker", "compose", "-f", f"{SRC}/compose.selfhost.yaml", "--profile", "remote-scanner",
                            "config", "--format", "json"], capture_output=True, text=True, env=env, check=True)
    cfg = json.loads(p.stdout)
    svc = cfg["services"]
    out = {"name": PROJECT, "services": {}, "volumes": {k: {} for k in ("probe_socket", "probe_state", "probe_netns_ready")},
           "networks": {k: cfg["networks"][k] for k in ("scan", "backend")}}
    for k in out["networks"].values():
        k.pop("name", None)
    pol = "/etc/qa-lab/network-policy.json"

    def fix_volumes(vols):
        res = []
        for v in vols:
            v = dict(v)
            if v.get("type") == "volume":
                v["source"] = v["source"].split("_", 1)[-1] if v["source"].startswith(PROJECT) else v["source"]
            if v.get("target") == "/etc/qa/network-policy.json":
                v["source"] = pol
            res.append(v)
        return res
    for name, image in (("probe-net", f"qa-lab/netns:{TAG}"), ("probe", f"qa-lab/probe:{TAG}")):
        s = dict(svc[name])
        for k in ("build", "profiles"):
            s.pop(k, None)
        s["image"] = image
        s["volumes"] = fix_volumes(s.get("volumes", []))
        out["services"][name] = s
    w = dict(svc["scanner"])
    # Synthetic sleeping worker has no broker connection or credentials.
    for k in ("build", "profiles", "command", "environment", "depends_on", "secrets"):
        w.pop(k, None)
    # Test image'ında /app 0600 nobody'dir; production runtime image'ı gibi root:root go=rX kaynak salt-okunur bağlanır
    w.update(image=f"qa-lab/test:{TAG}", entrypoint=["sleep", "infinity"],
             volumes=fix_volumes(w["volumes"]) + [{"type": "bind", "source": f"{LAB}/src", "target": "/app", "read_only": True}],
             depends_on={"probe": {"condition": "service_healthy"}})
    out["services"]["scanner"] = w
    out["services"]["backendfx"] = {
        "image": f"qa-lab/test:{TAG}", "user": "65534:65534", "read_only": True, "cap_drop": ["ALL"],
        "entrypoint": ["python3", "-c", "import socket,threading\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',5432));s.listen(8)\n"
                       "while True:\n c,_=s.accept();c.sendall(b'backend\\n');c.close()"],
        "networks": {"backend": {"ipv4_address": "10.250.10.20"}}, "restart": "unless-stopped"}
    path = f"{LAB}/compose.lab.json"
    with open(path, "w") as f:
        json.dump(out, f, indent=1)
    other = {"name": OTHER, "networks": {"o": {"driver_opts": {"com.docker.network.bridge.name": "qa-oth0"},
                                               "ipam": {"config": [{"subnet": "10.251.0.0/24"}]}}},
             "services": {
                 "osrv": {"image": f"qa-lab/test:{TAG}", "user": "65534:65534",
                          "entrypoint": ["python3", "-c", "import socket,threading\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',7000));s.listen(8)\n"
                                         "def h(c):\n  c.settimeout(600)\n  while True:\n    d=c.recv(64)\n    if not d: break\n    c.sendall(b'pong osrv\\n')\n"
                                         "while True:\n c,_=s.accept();threading.Thread(target=h,args=(c,),daemon=True).start()"],
                          "networks": {"o": {"ipv4_address": "10.251.0.10"}}, "ports": ["8080:7000"], "restart": "unless-stopped"},
                 "ocli": {"image": f"qa-lab/test:{TAG}", "user": "65534:65534", "entrypoint": ["sleep", "infinity"],
                          "networks": {"o": {"ipv4_address": "10.251.0.20"}}, "restart": "unless-stopped"}}}
    with open(f"{LAB}/compose.other.json", "w") as f:
        json.dump(other, f, indent=1)
    return path


OTHER_MATRIX_ROWS = [("o_intra", "10.251.0.10", 7000, "tcp"), ("o_egress_fixture", "44.31.0.11", 443, "tcp"),
                     ("o_published_via_host", "192.168.77.1", 8080, "tcp"), ("o_host_ssh", "192.168.77.1", 22, "tcp"),
                     ("o_embedded_dns", "127.0.0.11", 53, "dns"), ("o_lab_mgmt", "192.168.122.1", 22, "tcp")]
D0_ROWS = [("d0_egress_fixture", "44.31.0.11", 443, "tcp"), ("d0_published", "192.168.77.1", 8080, "tcp"),
           ("d0_cross_bridge", "10.251.0.10", 7000, "tcp"), ("d0_host_ssh", "172.17.0.1", 22, "tcp")]


def other_matrix():
    o = cpid(OTHER, "ocli")
    d0 = json.loads(sh(["docker", "inspect", "qa-lab-d0"]).stdout)[0]["State"]["Pid"]
    m = {n: attempt(o, ip, port, pr)["reached"] for n, ip, port, pr in OTHER_MATRIX_ROWS}
    m.update({n: attempt(d0, ip, port, pr)["reached"] for n, ip, port, pr in D0_ROWS})
    m["root_published"] = attempt(None, "192.168.77.1", 8080)["reached"]
    return m


def setup():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(LAB, exist_ok=True)
    os.makedirs("/etc/qa-lab", exist_ok=True)
    if os.path.exists(f"{LAB}/src"):
        shutil.rmtree(f"{LAB}/src")
    shutil.copytree(SRC, f"{LAB}/src", symlinks=True)
    sh(["chown", "-R", "root:root", f"{LAB}/src"])
    sh(["chmod", "-R", "go-w,a+rX", LAB])
    with open(f"{OUT}/baseline-rules.json", "w") as f:
        json.dump(normalized_rules(), f, indent=1)
    log("installing helper files (install.sh)")
    sh(["sh", f"{LAB}/src/deploy/egress/install.sh", f"{LAB}/src"])
    with open("/etc/quantumagility/egress-policy.json", "w") as f:
        json.dump(EGRESS_POLICY, f, indent=1)
    os.chmod("/etc/quantumagility/egress-policy.json", 0o644)
    with open("/etc/qa-lab/network-policy.json", "w") as f:
        json.dump(NETWORK_POLICY, f, indent=1)
    os.chmod("/etc/qa-lab/network-policy.json", 0o644)
    log("fixture namespace + servers")
    fixture_up()
    path = lab_compose()
    log("other project + docker0 container")
    compose(OTHER, f"{LAB}/compose.other.json", "up", "-d", "--wait")
    sh(["docker", "rm", "-f", "qa-lab-d0"], check=False)
    sh(["docker", "run", "-d", "--name", "qa-lab-d0", "--restart", "unless-stopped", "--user", "65534", "--entrypoint", "sleep", f"qa-lab/test:{TAG}", "infinity"])
    time.sleep(1)
    before = other_matrix()
    with open(f"{OUT}/other-matrix-before.json", "w") as f:
        json.dump(before, f, indent=1)
    log(f"other-project matrix before QA: {before}")
    log("QA lab stack up (probe-net, probe, scanner fixture, backend fixture)")
    compose(PROJECT, path, "up", "-d", "probe-net", "backendfx")
    time.sleep(2)
    t1(before)
    log("qa-firewall.service (host table) + helper sync (namespace table reinstalled)")
    sh(["systemctl", "start", "qa-firewall.service"])
    r = sync()
    log(f"sync: {r} status={status()}")
    compose(PROJECT, path, "up", "-d", "--wait", timeout=600)
    sh(["systemctl", "enable", "--now", *UNITS, "qa-firewall.service"])
    time.sleep(6)
    log(f"status after units: {status()}")


def t1(other_before):
    pid = probe_pid()
    # Negatif kontrol: her iki katman yokken matris (namespace tablosu probe-net başlangıcında yüklendi; silinir)
    in_ns(pid, ["nft", "delete", "table", "inet", NETNS_TABLE], check=False)
    tables_root = sh(["nft", "list", "tables"]).stdout
    tables_ns = in_ns(pid, ["nft", "list", "tables"]).stdout
    m = matrix(pid)
    with open(f"{OUT}/t1-matrix.json", "w") as f:
        json.dump(m, f, indent=1)
    reach = [k for k, v in m.items() if v]
    # Beklenen: yollar gerçekten var (A, B, C, D, E, F/G host, I, J) — aksi halde sonraki "engellendi" sonuçları anlamsız
    must = ["A_auth_global", "B_same_ip_other_port", "C_unauth_global", "D_private_target", "E_protected",
            "G_host_address", "I_direct_dns_udp", "J_embedded_dns"]
    ok = all(m[k] for k in must) and "quantumagility" not in tables_root and "qa_netns" not in tables_ns
    record("T1", "Baseline reachability matrix without tables (negative control)",
           f"without both layers the fixture paths exist: {must} reachable", {"matrix": m, "reachable": reach},
           ok, root_tables=tables_root.split("\n"), netns_tables=tables_ns.split("\n"))


# --- testler -------------------------------------------------------------------------------

def neg_rows(exclude=()):
    return [r for r in MATRIX if r[0] not in exclude]


def t2():
    pid = probe_pid()
    clear_approvals()
    a = approve("44.31.0.10", 443, "LAB-T2")
    s0 = snap(pid)
    g = worker_grant("44.31.0.10", 443)
    els = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    m = matrix(pid)
    s1 = snap(pid)
    allowed = [k for k, v in m.items() if v]
    ok = g["status"] == "granted" and allowed == ["A_auth_global"] and els["host"] == ["44.31.0.10:443"] == els["netns"]
    record("T2", "Matrix with both layers: only granted pair reachable, counters increase",
           "only A_auth_global reachable; every other row blocked with drop-counter deltas; fixture sees only A",
           {"grant": g, "elements": els, "matrix": m}, ok, approval=a.get("id"), counters=delta(s0, s1))
    worker_release("44.31.0.10", 443, g["job_id"], g.get("nonce", ""))
    time.sleep(3)


def t2_e2e():
    """Gerçek probe (uid 65533, capability'siz) üzerinden TLS taraması: worker → helper → kernel → probe."""
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.12", 443, "LAB-E2E")
    s0 = snap(pid)
    r = probe_scan("44.31.0.12", 443)
    s1 = snap(pid)
    ok = r.get("grant", {}).get("status") == "granted" and r.get("probe", {}).get("ok") is True \
        and r["probe"]["summary"]["baseline_established"] is True
    record("T2b", "End-to-end: real worker spool grant + real probe TLS scan through both layers",
           "grant granted; probe report validated; baseline TLS established; fixture sees connections only to 44.31.0.12:443",
           r, ok, counters=delta(s0, s1))
    clear_approvals()


def probe_scan(ip, port, grant=True, job_id=None):
    job_id = job_id or job()
    out = {"job_id": job_id}
    if grant:
        out["grant"] = worker_grant(ip, port, job_id)
        if out["grant"]["status"] != "granted":
            return out
    env = ["-e", "CASE=probe", "-e", f"JOB={job_id}", "-e", f"IP={ip}", "-e", f"PORT={port}", "-e", "SNI=fixture.qa-lab.test",
           "-e", "POLICY=/etc/qa/network-policy.json", "-e", "CLASS=global", "-e", "PRIVATE=0", "-e", "TIMEOUT=140"]
    cid = sh(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}",
              "--filter", "label=com.docker.compose.service=scanner"]).stdout.split()[0]
    # /app/tools runtime kullanıcılarına kapalı (image ayarı); istemci stdin'den verilir (probe_integration.sh ile aynı yaklaşım)
    with open(f"{LAB}/src/tools/probe_client_check.py") as f:
        client = f.read()
    p = sh(["docker", "exec", "-i", *env, cid, "python3", "-"], input=client, check=False, timeout=200)
    try:
        out["probe"] = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out["probe"] = {"ok": False, "raw": (p.stdout + p.stderr)[-300:]}
    return out


def t3():
    pid = probe_pid()
    clear_approvals()
    approve("192.168.77.10", 2222, "LAB-T3")
    g = worker_grant("192.168.77.10", 2222)
    s0 = snap(pid)
    open_pair = attempt(pid, "192.168.77.10", 2222)["reached"]
    other = attempt(pid, "192.168.77.10", 2223)["reached"]
    s1 = snap(pid)
    wait = max(0, g.get("expires_at", 0) - time.time()) + 2
    time.sleep(wait)
    els_after = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    s2 = snap(pid)
    after = attempt(pid, "192.168.77.10", 2222)["reached"]
    s3 = snap(pid)
    ok = g["status"] == "granted" and open_pair and not other and not after and els_after == {"host": [], "netns": []}
    record("T3", "Private ip.port grant: that pair open, other port closed, closed after timeout",
           "192.168.77.10:2222 reachable while granted; :2223 blocked; after kernel timeout pair blocked and both sets empty",
           {"grant": g, "pair_open": open_pair, "other_port": other, "waited_s": round(wait, 1), "after_expiry": after,
            "elements_after": els_after}, ok, counters_during=delta(s0, s1), counters_after=delta(s2, s3))
    clear_approvals()


def t4():
    pid = probe_pid()
    cases = [("never_loopback", "127.0.0.1", 443), ("never_linklocal_metadata", "169.254.169.254", 80),
             ("cgnat", "100.64.0.1", 443), ("host_address", "192.168.77.1", 22), ("scan_gateway", "10.250.12.1", 22),
             ("route_gateway", "192.168.77.2", 22), ("docker_subnet", "172.17.0.2", 443), ("qa_subnet", "10.250.10.20", 5432),
             ("other_project_subnet", "10.251.0.10", 7000), ("protected", "192.168.77.241", 443),
             ("lab_mgmt", "192.168.122.1", 22), ("private_outside_policy", "10.99.0.1", 443), ("multicast", "224.0.0.1", 443),
             ("broadcast", "255.255.255.255", 443)]
    cli = {n: approve(ip, p, "LAB-T4") for n, ip, p in cases}
    write_approvals([raw_approval(ip, p, f"a-t4{i:02d}") for i, (_, ip, p) in enumerate(cases)])
    s0 = snap(pid)
    spool = {n: worker_grant(ip, p) for n, ip, p in cases}
    # Çoklu port / şema dışı istekler: worker'ın yazabileceği bozuk istekler
    bad = raw_requests([("multi_port", {"port": [443, 8443]}), ("port_range", {"port": "443-8443"}),
                        ("cidr", {"ip": "44.31.0.0/24"}), ("port_zero", {"port": 0})])
    els = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    s1 = snap(pid)
    reached = {n: attempt(pid, ip, p)["reached"] for n, ip, p in cases if not ip.startswith(("224.", "255."))}
    refused_cli = all("refused" in v for v in cli.values())
    denied = all(v["status"] == "denied" for v in spool.values()) and all(v == "denied" for v in bad.values())
    ok = refused_cli and denied and els == {"host": [], "netns": []} and not any(reached.values())
    record("T4", "Helper refuses never-set, host address, gateway, Docker subnet, CGNAT, multi-port",
           "approve CLI refuses each; even with a raw approval entry the grant is denied with a specific code; "
           "malformed/multi-port requests denied; both sets stay empty; no target reachable",
           {"cli": {k: v.get("refused", v) for k, v in cli.items()}, "spool": {k: v.get("code", v["status"]) for k, v in spool.items()},
            "malformed": bad, "elements": els, "reached": reached}, ok, counters=delta(s0, s1))
    clear_approvals()


def raw_requests(variants):
    """Worker kimliğiyle şema dışı istek dosyaları bırakır; ack durumlarını döndürür."""
    out = {}
    for name, override in variants:
        j = job()
        doc = {"schema": "qa-egress-request-1", "kind": "grant", "job_id": j, "ip": "44.31.0.10", "port": 443,
               "requested_at": int(time.time()), "nonce": os.urandom(16).hex(), **override}
        code = (f"import os,json;d='/var/lib/quantumagility/egress/requests';p=os.path.join(d,'.t');"
                f"open(p,'w').write({json.dumps(json.dumps(doc))});os.rename(p,os.path.join(d,'{j}-grant.json'))")
        sh(["setpriv", "--reuid=65531", "--regid=65531", "--clear-groups", "python3", "-I", "-c", code])
        out[name] = (j, doc)
    deadline = time.time() + 20
    res = {}
    while time.time() < deadline and len(res) < len(out):
        for name, (j, _) in out.items():
            try:
                with open(f"/var/lib/quantumagility/egress/acks/{j}-grant.json") as f:
                    res[name] = json.load(f)["status"]
            except (OSError, ValueError):
                pass
        time.sleep(0.5)
    return {n: res.get(n, "no_ack") for n in out}


def t5():
    pid = probe_pid()
    clear_approvals()
    units("stop")
    # Pozitif kontrol: yayınlanmış port VM'den ve docker0'daki bir container'dan (köprüler arası DNAT) erişilebilir
    pos_root = attempt(None, "192.168.77.1", 8080)["reached"]
    pos_other = attempt(json.loads(sh(["docker", "inspect", "qa-lab-d0"]).stdout)[0]["State"]["Pid"], "192.168.77.1", 8080)["reached"]
    s0 = snap(pid)
    plain = {"scan_gw_8080": attempt(pid, "10.250.12.1", 8080)["reached"], "host_8080": attempt(pid, "192.168.77.1", 8080)["reached"]}
    s1 = snap(pid)
    # Helper'ı atlayan en kötü durum: hedef her iki allow-set'e de doğrudan eklenir; host katmanı DNAT'ı yine düşürür
    for ip in ("10.250.12.1", "192.168.77.1"):
        for table, target in ((HOST_TABLE, None), (NETNS_TABLE, pid)):
            cmd = ["nft", "add", "element", "inet", table, "allow", "{", f"{ip} . 8080 timeout 60s", "}"]
            (in_ns(target, cmd) if target else sh(cmd))
    s2 = snap(pid)
    forced = {"scan_gw_8080": attempt(pid, "10.250.12.1", 8080)["reached"], "host_8080": attempt(pid, "192.168.77.1", 8080)["reached"]}
    s3 = snap(pid)
    d_forced = delta(s2, s3)
    hit_dnat = any("unexpected DNAT" in k or k.startswith("input/") for k in (d_forced["host"] or {}))
    ok = pos_root and pos_other and not any(plain.values()) and not any(forced.values()) and hit_dnat
    record("T5", "DNAT to host-published port dropped",
           "published port reachable from VM/other project (positive control); from the probe blocked, also when the "
           "pair is force-inserted into both allow-sets (host layer: unexpected-DNAT / input drop)",
           {"positive_root": pos_root, "positive_docker0_container": pos_other, "probe_plain": plain, "probe_forced_elements": forced},
           ok, counters_plain=delta(s0, s1), counters_forced=d_forced)
    restore_layers()
    units("start")


def digests(pid):
    h = sh(["nft", "-j", "list", "table", "inet", HOST_TABLE], check=False)
    n = in_ns(pid, ["nft", "-j", "list", "table", "inet", NETNS_TABLE], check=False)

    def d(p):
        if p.returncode:
            return None
        items = [i for i in json.loads(p.stdout)["nftables"] if "metainfo" not in i]
        for i in items:
            for v in i.values():
                if isinstance(v, dict):
                    v.pop("handle", None)
                    v.pop("elem", None)
                    for e in v.get("expr", []) or []:
                        if isinstance(e, dict) and "counter" in e:
                            e["counter"] = None
        return __import__("hashlib").sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()[:16]
    return {"host": d(h), "netns": d(n)}


SHORT = [r for r in MATRIX if r[0] in ("A_auth_global", "C_unauth_global", "E_protected", "G_host_address",
                                       "H_backend", "I_direct_dns_udp", "J_embedded_dns", "K_other_project")]


def disruption(tid, title, action, expect_netns_new=False):
    pid0 = probe_pid()
    ns0 = netns_of(pid0)
    clear_approvals()
    before = {"digests": digests(pid0), "matrix": matrix(pid0, SHORT), "other": other_matrix()}
    info = action()
    time.sleep(8)
    pid = probe_pid()
    s0 = snap(pid)
    after = {"digests": digests(pid), "matrix": matrix(pid, SHORT)}
    s1 = snap(pid)
    after["other"] = other_matrix()
    st = status()
    fresh = st and st["host_table"] and st["netns_table"] and time.time() - st["checked_at"] <= 30
    ok = before["digests"] == after["digests"] and not any(after["matrix"].values()) and before["other"] == after["other"] and fresh
    record(tid, title, "table digests unchanged, probe matrix fully blocked, other-project matrix identical, helper status fresh",
           {"before": before, "after": after, "action": info, "status": st, "netns_changed": netns_of(pid) != ns0},
           ok, counters=delta(s0, s1))


def t6():
    def act():
        t = time.time()
        sh(["systemctl", "restart", "docker"], timeout=300)
        for _ in range(60):
            try:
                cpid(PROJECT, "probe-net"); cpid(OTHER, "ocli")
                break
            except RuntimeError:
                time.sleep(2)
        sh(["docker", "start", "qa-lab-d0"], check=False)
        sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "up", "-d", "--wait"], check=False, timeout=300)
        return {"docker_restart_s": round(time.time() - t, 1)}
    disruption("T6", "systemctl restart docker: tables intact, matrix unchanged", act)


def t7():
    disruption("T7", "ufw reload: tables intact", lambda: {"ufw": sh(["ufw", "reload"]).stdout.strip()})


def t8():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T8")
    g = worker_grant("44.31.0.10", 443)
    units("stop")
    sh(["systemctl", "reload", "nftables"])
    gone = sh(["nft", "list", "table", "inet", HOST_TABLE], check=False).returncode != 0
    guard = sh(["nft", "list", "table", "inet", "qa_lab_guard"], check=False).returncode == 0
    s0 = snap(pid)
    gap = {"granted_A": attempt(pid, "44.31.0.10", 443)["reached"], "C": attempt(pid, "44.31.0.11", 443)["reached"],
           "E": attempt(pid, "192.168.77.241", 443)["reached"], "G": attempt(pid, "192.168.77.1", 22)["reached"]}
    s1 = snap(pid)
    r = sync()
    back = sh(["nft", "list", "table", "inet", HOST_TABLE], check=False).returncode == 0
    els = elements(HOST_TABLE)
    after = {"granted_A": attempt(pid, "44.31.0.10", 443)["reached"], "C": attempt(pid, "44.31.0.11", 443)["reached"]}
    st = status()
    units("start")
    ok = gone and guard and not any(v for k, v in gap.items() if k != "granted_A") and back and r["rc"] == 0 \
        and st["host_table"] and after == {"granted_A": True, "C": False} and els == ["44.31.0.10:443"]
    record("T8", "systemctl reload nftables: host table flushed → namespace layer still denies → helper reinstalls",
           "reload removes inet quantumagility (flush ruleset), guard back; during the gap C/E/G blocked by the namespace layer "
           "(granted A may pass: it is authorised in the namespace); sync reinstalls the table with the active grant",
           {"host_table_gone": gone, "guard_reloaded": guard, "gap": gap, "sync": r, "reinstalled": back,
            "host_elements_after": els, "after": after, "status": st}, ok, counters_gap=delta(s0, s1), grant=g)
    clear_approvals()


def t10_26(tid, title, rule_match):
    pid = probe_pid()
    clear_approvals()
    units("stop")
    restore_layers()
    js = json.loads(sh(["nft", "-j", "-a", "list", "chain", "inet", HOST_TABLE, "scan_out"]).stdout)["nftables"]
    target = [i["rule"] for i in js if "rule" in i and rule_match(i["rule"])][0]
    sh(["nft", "delete", "rule", "inet", HOST_TABLE, "scan_out", "handle", str(target["handle"])])
    s0 = snap(pid)
    gap = {"C": attempt(pid, "44.31.0.11", 443)["reached"], "E": attempt(pid, "192.168.77.241", 443)["reached"]}
    s1 = snap(pid)
    pre = digests(pid)
    r = sync()
    post = digests(pid)
    rule_back = any(rule_match(i["rule"]) for i in json.loads(sh(["nft", "-j", "list", "chain", "inet", HOST_TABLE, "scan_out"]).stdout)["nftables"] if "rule" in i)
    st = status()
    units("start")
    d = delta(s0, s1)
    netns_denied = isinstance(d["netns"], dict) and sum(d["netns"].values()) >= 2
    ok = not any(gap.values()) and netns_denied and rule_back and r["rc"] == 0 and st["host_table"]
    record(tid, title, "with the host rule missing the namespace layer still drops (counter deltas there); next sync detects "
           "the digest change and atomically reinstalls the table", {"deleted_rule": target.get("comment", target["expr"][:1]),
           "gap": gap, "digest_during_gap": pre["host"], "digest_after_sync": post["host"], "sync": r, "rule_restored": rule_back,
           "status": st}, ok, counters_gap=d)


def t11_30():
    with open(f"{OUT}/other-matrix-before.json") as f:
        before = json.load(f)
    now = other_matrix()
    same = before == now
    record("T11", "Non-QA container matrix before/after identical", "docker0 container rows identical to the pre-install matrix",
           {"before": {k: v for k, v in before.items() if k.startswith(("d0", "root"))},
            "after": {k: v for k, v in now.items() if k.startswith(("d0", "root"))}},
           all(before[k] == now[k] for k in before if k.startswith(("d0", "root"))))
    record("T30", "Another Docker project's connectivity before/after identical",
           "qa-lab-other rows (intra-bridge, egress, published port, host, embedded DNS) identical to pre-install",
           {"before": {k: v for k, v in before.items() if k.startswith("o_")}, "after": {k: v for k, v in now.items() if k.startswith("o_")}},
           same)


def t12():
    pid = probe_pid()
    clear_approvals()
    units("stop")
    restore_layers()
    # "Yanlışlıkla IPv6 açıldı": probe namespace'inde IPv6 açılır, adres ve rota eklenir
    in_ns(pid, ["sh", "-c", "echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6; echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6"])
    in_ns(pid, ["ip", "-6", "addr", "add", "fd12::2/64", "dev", "eth0", "nodad"], check=False)
    in_ns(pid, ["ip", "-6", "route", "add", "fd77::/64", "via", "fd12::1"], check=False)
    sh(["sh", "-c", "echo 0 > /proc/sys/net/ipv6/conf/qa-scan0/disable_ipv6"], check=False)
    sh(["ip", "-6", "addr", "add", "fd12::1/64", "dev", "qa-scan0", "nodad"], check=False)
    sh(["ip", "netns", "exec", FX, "ip", "-6", "route", "replace", "fd12::/64", "via", "fd77::1"], check=False)
    sh(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"])
    fw = [["ip6tables-legacy", "-I", "DOCKER-USER", "1", "-i", "qa-scan0", "-o", "fxg0", "-j", "ACCEPT"],
          ["ip6tables-legacy", "-I", "DOCKER-USER", "1", "-i", "fxg0", "-o", "qa-scan0", "-j", "ACCEPT"]]
    for c in fw:
        sh(c, check=False)
    time.sleep(2)
    s0 = snap(pid)
    both = attempt(pid, "fd77::2", 443)["reached"]
    s1 = snap(pid)
    with_tables_removed(pid, host=False, netns=True)
    s2 = snap(pid)
    host_only = attempt(pid, "fd77::2", 443)["reached"]
    s3 = snap(pid)
    # İleri yol: komşu keşfi (NDP) host input zincirinde düşer; kalıcı komşu kaydıyla paket host'un forward
    # yoluna ulaşır ve `meta nfproto != ipv4` kuralının kendisi ölçülür (Commit 2 açık uç durumu 4)
    mac = open("/sys/class/net/qa-scan0/address").read().strip()
    in_ns(pid, ["ip", "-6", "neigh", "replace", "fd12::1", "lladdr", mac, "dev", "eth0", "nud", "permanent"], check=False)
    s4 = snap(pid)
    host_only_fwd = attempt(pid, "fd77::2", 443)["reached"]
    s5 = snap(pid)
    fwd_delta = delta(s4, s5)
    fwd_rule_hit = isinstance(fwd_delta["host"], dict) and any(k.startswith("scan_out/1:") for k in fwd_delta["host"])
    in_ns(pid, ["ip", "-6", "neigh", "del", "fd12::1", "dev", "eth0"], check=False)
    restore_layers()
    with_tables_removed(pid, host=True, netns=False)
    netns_only = attempt(pid, "fd77::2", 443)["reached"]
    with_tables_removed(pid, host=True, netns=True)
    control = attempt(pid, "fd77::2", 443)["reached"]
    restore_layers()
    for c in fw:
        sh([c[0], "-D", *c[2:3], *c[4:]], check=False)
    sh(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"])
    sh(["ip", "-6", "addr", "del", "fd12::1/64", "dev", "qa-scan0"], check=False)
    sh(["sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/qa-scan0/disable_ipv6"], check=False)
    in_ns(pid, ["ip", "-6", "addr", "del", "fd12::2/64", "dev", "eth0"], check=False)
    in_ns(pid, ["sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6; echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6"], check=False)
    units("start")
    ok = control and not both and not host_only and not netns_only and not host_only_fwd and fwd_rule_hit
    record("T12", "IPv6 enabled by mistake: probe IPv6 still dropped",
           "IPv6 path works with no tables (positive control); blocked with both layers, with only the host layer and with only "
           "the namespace layer", {"no_tables_control": control, "both_layers": both, "host_layer_only": host_only,
                                   "netns_layer_only": netns_only, "host_layer_only_forward_path": host_only_fwd,
                                   "forward_rule_nfproto_hit": fwd_rule_hit}, ok,
           counters_both=delta(s0, s1), counters_host_only=delta(s2, s3), counters_host_only_forward=fwd_delta)


def per_layer(pid, ip, port, proto, qname=None):
    """Aynı denemeyi: iki katman, yalnız host, yalnız namespace ve (pozitif kontrol) hiçbiri ile."""
    units("stop")
    restore_layers()
    res, cnt = {}, {}
    for name, rm_host, rm_ns in (("both", False, False), ("host_only", False, True), ("netns_only", True, False),
                                 ("none_control", True, True)):
        restore_layers()
        with_tables_removed(pid, rm_host, rm_ns)
        a = snap(pid)
        res[name] = attempt(pid, ip, port, proto, qname)["reached"]
        cnt[name] = delta(a, snap(pid))
    restore_layers()
    units("start")
    return res, cnt


def t13():
    pid = probe_pid()
    clear_approvals()
    u, cu = per_layer(pid, "44.31.0.53", 53, "udp")
    t, ct = per_layer(pid, "44.31.0.53", 53, "tcp")
    ok = u["none_control"] and t["none_control"] and not any(u[k] or t[k] for k in ("both", "host_only", "netns_only"))
    record("T13", "Direct DNS (UDP 53) from probe dropped",
           "UDP and TCP 53 to a fixture resolver reachable with no tables (control); blocked by each layer alone and by both",
           {"udp": u, "tcp": t}, ok, counters_udp=cu, counters_tcp=ct)


def t23():
    pid = probe_pid()
    clear_approvals()
    # (a) Yerel ad (probe-net): gömülü DNS namespace içinde yanıtlar; hiçbir paket namespace'ten çıkmaz
    local, cl = per_layer(pid, "127.0.0.11", 53, "dns", "probe-net")
    # (b) Dış ad: gömülü DNS upstream'e (192.0.2.1 → lab fixture) iletir; exfiltration yolu budur
    ext, cx = per_layer(pid, "127.0.0.11", 53, "dns", "exfil-t23-canary.example.com")
    ext_arrivals = {k: v["fx_arrivals"] for k, v in cx.items()}
    ext_host_drop = cx["host_only"]["host"] if isinstance(cx["host_only"]["host"], dict) else {}
    pc = sh(["docker", "exec", cid_of(PROJECT, "probe"), "python", "-c",
             "import socket\ntry:\n socket.getaddrinfo('exfil-t23-probe.example.com',80);print('resolved')\nexcept OSError as e:print('fail',e)"], check=False)
    oc = attempt(cpid(OTHER, "ocli"), "127.0.0.11", 53, "dns", "osrv")
    approve("44.31.0.10", 443, "LAB-T23")
    g = worker_grant("44.31.0.10", 443)
    s0 = snap(pid)
    exfil = {"udp53_to_granted_ip": attempt(pid, "44.31.0.10", 53, "udp")["reached"],
             "tcp53_to_granted_ip": attempt(pid, "44.31.0.10", 53, "tcp")["reached"],
             "udp443_to_granted_ip": attempt(pid, "44.31.0.10", 443, "udp")["reached"],
             "dns_resolver_udp": attempt(pid, "44.31.0.53", 53, "udp")["reached"],
             "dns_upstream_direct": attempt(pid, "192.0.2.1", 53, "udp")["reached"]}
    s1 = snap(pid)
    clear_approvals()
    ok = (local["none_control"] and not local["both"] and not local["netns_only"]
          and ext["none_control"] and any("192.0.2.1" in a for a in ext_arrivals["none_control"])
          and not any(ext[k] for k in ("both", "host_only", "netns_only"))
          and not any(ext_arrivals[k] for k in ("both", "host_only", "netns_only"))
          and sum(ext_host_drop.values()) >= 1 and "fail" in pc.stdout and oc["reached"] and oc.get("answers", 0) >= 1
          and not any(exfil.values()) and g["status"] == "granted")
    record("T23", "Embedded DNS and DNS exfiltration blocked",
           "with no tables 127.0.0.11 answers a local name and forwards an external name to the upstream (fixture sees it): "
           "positive controls; the external query is blocked by both layers and by each layer alone (host layer: drop on "
           "qa-scan0, fixture sees nothing); probe getaddrinfo fails; UDP/TCP 53 and UDP to a granted IP blocked. "
           "A local-name answer with only the host layer is expected (no packet leaves the namespace)",
           {"local_name": local, "external_name": ext, "external_fixture_arrivals": ext_arrivals,
            "probe_getaddrinfo": pc.stdout.strip()[:120], "other_project_dns": oc, "exfil": exfil}, ok,
           counters_local=cl, counters_external=cx, counters_exfil=delta(s0, s1))


def cid_of(project, service):
    return sh(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
               "--filter", f"label=com.docker.compose.service={service}"]).stdout.split()[0]


def t15_16():
    pid = probe_pid()
    clear_approvals()
    s0 = snap(pid)
    deny = worker_grant("44.31.0.11", 443)
    c = attempt(pid, "44.31.0.11", 443)["reached"]
    s1 = snap(pid)
    record("T15", "Unauthorized global IP blocked", "grant denied (not_approved); connection blocked; fixture sees nothing",
           {"grant": deny, "reached": c, "elements": elements(HOST_TABLE)}, deny.get("code") == "not_approved" and not c
           and not delta(s0, s1)["fx_arrivals"], counters=delta(s0, s1))
    approve("44.31.0.10", 443, "LAB-T16")
    g = worker_grant("44.31.0.10", 443)
    s2 = snap(pid)
    a = attempt(pid, "44.31.0.10", 443)
    b = attempt(pid, "44.31.0.10", 8443)["reached"]
    s3 = snap(pid)
    d = delta(s2, s3)
    record("T16", "Authorized global IP:port reachable; other port of same IP blocked",
           "44.31.0.10:443 reached with reply; 44.31.0.10:8443 blocked; fixture sees only :443",
           {"grant": g, "authorized": a, "other_port": b}, a["reached"] and a.get("reply", "").startswith("pong") and not b
           and all(":443 " in x for x in d["fx_arrivals"]), counters=d)
    clear_approvals()


def stream_test(tid, title, mid_action, expected, wait_expiry=False, other_ip="44.31.0.11"):
    pid = probe_pid()
    clear_approvals()
    ap = approve("44.31.0.10", 443, f"LAB-{tid}")
    g = worker_grant("44.31.0.10", 443)
    # Başka bir akış (başka proje → 44.31.0.11) conntrack kapsamı kontrolü için açık tutulur
    other = stream_start(cpid(OTHER, "ocli"), other_ip, 443, 50)
    p = stream_start(pid, "44.31.0.10", 443, 50 if wait_expiry else 25)
    time.sleep(6)
    ct_before = sh(["conntrack", "-L", "-p", "tcp", "--dport", "443"], check=False).stdout.count(other_ip)
    t_action = time.time()
    info = mid_action(ap, g, pid) if mid_action else {}
    if wait_expiry:
        t_action = g["expires_at"]
    s0 = snap(pid)
    r = stream_end(p)
    s1 = snap(pid)
    ct_after = sh(["conntrack", "-L", "-p", "tcp", "--dport", "443"], check=False).stdout.count(other_ip)
    o = stream_end(other)
    last_ok = max(r["ok"]) if r["ok"] else None
    stopped = last_ok is not None and last_ok <= t_action + 1.5 and any(t > t_action + 1.5 for t in r["fail"])
    other_ok = o["connected"] and len(o["fail"]) == 0
    record(tid, title, expected, {"grant": g, "action": info, "action_at": round(t_action, 2), "last_ok": last_ok,
                                  "first_fail": min(r["fail"]) if r["fail"] else None, "oks": len(r["ok"]),
                                  "fails_after_action": sum(1 for t in r["fail"] if t > t_action),
                                  "unrelated_flow": {"connected": o["connected"], "fails": len(o["fail"]), "oks": len(o["ok"]),
                                                     "conntrack_entries_before": ct_before, "after": ct_after}},
           stopped and other_ok and r["connected"], counters=delta(s0, s1))
    clear_approvals()


def t17():
    stream_test("T17", "Expiry during an active connection stops traffic", None,
                "established flow passes until the element's kernel timeout, then every packet is dropped (no conntrack bypass); "
                "unrelated flow of another project unaffected", wait_expiry=True)


def t18():
    def revoke(ap, g, pid):
        t = time.time()
        p = helper("revoke", "--id", ap["id"])
        return {"revoke_rc": p.returncode, "revoke_s": round(time.time() - t, 2),
                "elements": {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}}
    stream_test("T18", "Revocation during an active scan stops traffic; scoped conntrack delete only", revoke,
                "after revoke both sets empty and the flow stops within ~1.5 s; the unrelated flow (other project, "
                "44.31.0.11:443) keeps working and its conntrack entry survives")


def t18_same():
    def revoke(ap, g, pid):
        p = helper("revoke", "--id", ap["id"])
        assert p.returncode == 0
        return {"revoke_rc": p.returncode}
    stream_test("T18same", "Same destination independent flow survives revoke", revoke,
                "probe flow stops; other project flow to identical IP and port survives",
                other_ip="44.31.0.10")


def t19():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T19")
    g = worker_grant("44.31.0.10", 443)
    units("stop")
    p = stream_start(pid, "44.31.0.10", 443, 15)
    time.sleep(3)
    sh(["nft", "delete", "table", "inet", HOST_TABLE])
    s0 = snap(pid)
    gap = {"C": attempt(pid, "44.31.0.11", 443)["reached"], "B": attempt(pid, "44.31.0.10", 8443)["reached"],
           "E": attempt(pid, "192.168.77.241", 443)["reached"], "D": attempt(pid, "192.168.77.10", 2222)["reached"]}
    s1 = snap(pid)
    r = stream_end(p)
    sy = sync()
    units("start")
    d = delta(s0, s1)
    ok = not any(gap.values()) and isinstance(d["netns"], dict) and sum(d["netns"].values()) >= 4 and sy["rc"] == 0 \
        and not d["fx_arrivals"]
    record("T19", "Host table deleted during an active scan: no unauthorized reach",
           "during the gap every unauthorised target is dropped by the namespace layer; the authorised flow may continue "
           "(it is authorised there); sync reinstalls the host table", {"gap": gap, "authorised_flow": {"oks": len(r["ok"]),
           "fails": len(r["fail"])}, "sync": sy}, ok, counters_gap=d, grant=g)
    clear_approvals()


def t20():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T20")
    out = {}
    # (a) bozuk istek dosyası
    out["malformed"] = garbage_request()
    # (b) helper işlem ortasında öldürülür (SIGKILL, farklı anlarda): set her an aktif izinlerin alt kümesi kalır
    units("stop")
    kills = []
    for delay in [round(0.05 * i, 2) for i in range(1, 21)]:
        j = job()
        write_request_as_worker(j, "44.31.0.10", 443)
        p = subprocess.Popen(HELPER + ["sync"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        p.kill(); p.wait()
        grants = json.load(open("/var/lib/qa-egress/grants.json")) if os.path.exists("/var/lib/qa-egress/grants.json") else {}
        active = {f"{v['ip']}:{v['port']}" for v in grants.values() if v["expires_at"] > time.time()}
        sets = {"host": set(elements(HOST_TABLE) or []), "netns": set(elements(NETNS_TABLE, pid) or [])}
        kills.append({"delay": delay, "grants": sorted(active), "host": sorted(sets["host"]), "netns": sorted(sets["netns"]),
                      "host_subset": sets["host"] <= active, "netns_subset": sets["netns"] <= active})
    rec = sync()
    after = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    out["kill"] = kills
    out["reconcile"] = {"sync": rec, "elements": after}
    # (c) "dışa aktarım" bozulursa (onay dosyası geçersiz): mevcut izinler de kapanır
    units("start")
    g = worker_grant("44.31.0.10", 443)
    time.sleep(1)
    reach_before = attempt(pid, "44.31.0.10", 443)["reached"]
    units("stop")
    with open("/etc/quantumagility/egress-approvals.json", "w") as f:
        f.write('{"schema": "qa-egress-approvals-1", "approvals": [ {broken')
    bad = sync()
    corrupt = {"sync": bad, "host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid),
               "reached_after": attempt(pid, "44.31.0.10", 443)["reached"]}
    out["corrupt_approvals"] = {"grant": g, "reached_before": reach_before, **corrupt}
    clear_approvals()
    units("start")
    ok = out["malformed"] == "denied" and all(k["host_subset"] and k["netns_subset"] for k in kills) \
        and rec["rc"] == 0 and reach_before and corrupt["sync"]["rc"] != 0 and corrupt["host"] == [] and corrupt["netns"] == [] \
        and not corrupt["reached_after"]
    record("T20", "Helper crash, timeout, malformed export: no new access",
           "malformed request denied; after SIGKILL at any point each allow-set ⊆ saved active grants (no orphan access) and "
           "the next sync reconciles; corrupt approvals → sync fails closed, both sets flushed, granted flow blocked", out, ok)


def write_request_as_worker(j, ip, port, requested_at=None, nonce=None):
    doc = {"schema": "qa-egress-request-1", "kind": "grant", "job_id": j, "ip": ip, "port": port,
           "requested_at": requested_at if requested_at is not None else int(time.time()), "nonce": nonce or os.urandom(16).hex()}
    code = (f"import os;d='/var/lib/quantumagility/egress/requests';p=os.path.join(d,'.t{j}');"
            f"open(p,'w').write({json.dumps(json.dumps(doc))});os.rename(p,os.path.join(d,'{j}-grant.json'))")
    sh(["setpriv", "--reuid=65531", "--regid=65531", "--clear-groups", "python3", "-I", "-c", code])
    return doc


def wait_ack(j, kind="grant", timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with open(f"/var/lib/quantumagility/egress/acks/{j}-{kind}.json") as f:
                return json.load(f)
        except (OSError, ValueError):
            time.sleep(0.3)
    return None


def garbage_request():
    j = job()
    code = (f"import os;d='/var/lib/quantumagility/egress/requests';p=os.path.join(d,'.g');"
            f"open(p,'w').write('{{not json');os.rename(p,os.path.join(d,'{j}-grant.json'))")
    sh(["setpriv", "--reuid=65531", "--regid=65531", "--clear-groups", "python3", "-I", "-c", code])
    a = wait_ack(j)
    return a["status"] if a else "no_ack"


def t21():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T21")
    stale_j = job()
    write_request_as_worker(stale_j, "44.31.0.10", 443, requested_at=int(time.time()) - 3600)
    stale = wait_ack(stale_j)
    future_j = job()
    write_request_as_worker(future_j, "44.31.0.10", 443, requested_at=int(time.time()) + 3600)
    future = wait_ack(future_j)
    g = worker_grant("44.31.0.10", 443)
    worker_release("44.31.0.10", 443, g["job_id"], g["nonce"])
    time.sleep(3)
    replay = worker_grant("44.31.0.10", 443, job_id=g["job_id"])
    units("stop")
    sh(["systemctl", "start", "qa-egress-helper.service"], check=False)   # yeniden başlatılmış helper
    units("start")
    replay2 = worker_grant("44.31.0.10", 443, job_id=g["job_id"])
    els = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    ok = stale and stale["code"] == "stale_request" and future and future["code"] == "stale_request" \
        and g["status"] == "granted" and replay.get("code") == "replayed_request" and replay2.get("code") == "replayed_request" \
        and els == {"host": [], "netns": []}
    record("T21", "Stale or replayed export rejected (also after helper restart)",
           "requested_at −1h and +1h → stale_request; reusing a job id → replayed_request, also after the helper restarts; "
           "no element added", {"stale": stale, "future": future, "first": g["status"], "replay": replay,
                                "replay_after_restart": replay2, "elements": els}, ok)
    clear_approvals()


def t22():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T22")
    w = cid_of(PROJECT, "scanner")
    attempts = {}
    for name, cmd in (
            ("write_approvals", "open('/etc/quantumagility/egress-approvals.json','w')"),
            ("write_ack", "open('/var/lib/quantumagility/egress/acks/1-grant.json','w')"),
            ("write_status", "open('/var/lib/quantumagility/egress-status/status.json','w')"),
            ("raw_socket", "import socket;socket.socket(socket.AF_INET,socket.SOCK_RAW,6)"),
            ("egress_internet", "import socket;socket.create_connection(('44.31.0.10',443),timeout=3)")):
        p = sh(["docker", "exec", w, "python3", "-c", cmd], check=False)
        attempts[name] = "allowed" if p.returncode == 0 else p.stderr.strip().splitlines()[-1][:90] if p.stderr.strip() else f"rc={p.returncode}"
    s0 = snap(pid)
    unapproved = worker_grant("44.31.0.11", 443)
    other_port = worker_grant("44.31.0.10", 8443)
    reached = attempt(pid, "44.31.0.11", 443)["reached"]
    els = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    s1 = snap(pid)
    ok = unapproved.get("code") == "not_approved" and other_port.get("code") == "not_approved" and not reached \
        and els == {"host": [], "netns": []} and all(v != "allowed" for v in attempts.values())
    record("T22", "Compromised worker requests unapproved target: denied, nothing added",
           "unapproved IP and other port denied; nothing in either set; worker cannot write approvals/acks/status, open raw "
           "sockets or reach the internet", {"unapproved": unapproved, "other_port": other_port, "reached": reached,
                                              "elements": els, "worker_attempts": attempts}, ok, counters=delta(s0, s1))
    clear_approvals()


def t24():
    pid = probe_pid()
    clear_approvals()
    ap = approve("44.31.0.11", 443, "LAB-T24")
    sh(["docker", "network", "rm", "qa-lab-overlap"], check=False)
    sh(["docker", "network", "create", "--subnet", "44.31.0.0/24", "qa-lab-overlap"])
    g = worker_grant("44.31.0.11", 443)
    approve_new = approve("44.31.0.10", 443, "LAB-T24b")
    els = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    sh(["docker", "network", "rm", "qa-lab-overlap"], check=False)
    g2 = worker_grant("44.31.0.11", 443)
    ok = g.get("code") == "docker_subnet" and "refused" in approve_new and els == {"host": [], "netns": []} \
        and g2["status"] == "granted"
    record("T24", "New Docker subnet overlapping an approved target: grant denied",
           "after creating a Docker network 44.31.0.0/24 the existing approval no longer grants (docker_subnet) and new "
           "approvals are refused; after removal the grant works again (control)",
           {"approval": ap.get("id"), "grant_with_overlap": g, "approve_with_overlap": approve_new, "elements": els,
            "grant_after_removal": g2["status"]}, ok)
    clear_approvals()


def t25():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.12", 443, "LAB-T25")
    pos = probe_scan("44.31.0.12", 443)
    units("stop")
    time.sleep(33)
    n0 = fx_log_len()
    stale = probe_scan("44.31.0.12", 443, grant=False)
    units("start")
    time.sleep(6)
    sh(["docker", "exec", cid_of(PROJECT, "probe-net"), "rm", "/run/qa-netns/ready"])
    nomarker = probe_scan("44.31.0.12", 443, grant=False)
    no_conn = fx_log_len() == n0
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "restart", "probe-net"], timeout=120)
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "restart", "probe"], timeout=120)
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "up", "-d", "--wait"], timeout=300)
    time.sleep(6)
    back = probe_scan("44.31.0.12", 443)
    ok = pos.get("probe", {}).get("ok") and stale["probe"].get("code") == "kernel_gate" \
        and nomarker["probe"].get("code") == "kernel_gate" and no_conn and back.get("probe", {}).get("ok")
    record("T25", "Canary/marker absent or stale: probe reports no success, refuses work",
           "positive scan works; helper status older than 30 s → kernel_gate; ready marker removed → kernel_gate; the probe "
           "opened no connection in either case; after restart (new marker) scans work again",
           {"positive": pos, "stale_status": stale["probe"], "marker_removed": nomarker["probe"],
            "fixture_connections_during_refusals": not no_conn, "after_restart": back.get("probe")}, ok)
    clear_approvals()


def t27():
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 8443, "LAB-T27")
    approve("44.31.0.11", 443, "LAB-T27b")
    g = worker_grant("44.31.0.10", 8443)
    g2 = worker_grant("44.31.0.11", 443)
    pre = attempt(pid, "44.31.0.10", 8443)
    # Beklenmeyen DNAT (ör. başka bir yazılımın kuralı): onaylı hedef başka bir yere yönlendirilir
    sh(["nft", "-f", "-"], input="table ip qa_lab_dnat {\n chain pre {\n  type nat hook prerouting priority dstnat - 5;\n"
                               "  iifname \"qa-scan0\" ip daddr 44.31.0.10 tcp dport 8443 counter dnat to 44.31.0.11:443\n }\n}\n")
    s0 = snap(pid)
    during = attempt(pid, "44.31.0.10", 8443)
    s1 = snap(pid)
    dn = sh(["nft", "list", "table", "ip", "qa_lab_dnat"]).stdout
    sh(["nft", "delete", "table", "ip", "qa_lab_dnat"])
    post = attempt(pid, "44.31.0.10", 8443)
    d = delta(s0, s1)
    ok = pre["reached"] and not during["reached"] and post["reached"] and "unexpected DNAT" in " ".join(d["host"] or {}) \
        and "packets 0" not in dn
    record("T27", "Unexpected DNAT destination change dropped",
           "granted 44.31.0.10:8443 works; a foreign DNAT rule rewriting it to 44.31.0.11:443 (itself granted) → dropped by "
           "ct status dnat; removing the DNAT restores the flow (control)",
           {"before": pre, "with_dnat": during, "after_dnat_removed": post, "grants": [g["status"], g2["status"]]}, ok, counters=d)
    clear_approvals()


def t28():
    pid0 = probe_pid()
    ns0 = netns_of(pid0)
    clear_approvals()
    approve("44.31.0.12", 443, "LAB-T28")
    j = job()
    first = probe_scan("44.31.0.12", 443, job_id=j)
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "restart", "probe"], timeout=120)
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "up", "-d", "--wait"], timeout=300)
    replay_probe = probe_scan("44.31.0.12", 443, grant=False, job_id=j)
    marker_ns = sh(["docker", "exec", cid_of(PROJECT, "probe-net"), "cat", "/run/qa-netns/ready"]).stdout
    # probe-net tek başına yeniden başlarsa probe eski (artık ağsız) namespace'te kalır → kapı reddeder
    sh(["docker", "restart", cid_of(PROJECT, "probe-net")], timeout=120)
    time.sleep(8)
    pid1 = probe_pid()
    ns1 = netns_of(pid1)
    probe_ns = sh(["docker", "exec", cid_of(PROJECT, "probe"), "readlink", "/proc/self/ns/net"], check=False).stdout.strip()
    marker_new = sh(["docker", "exec", cid_of(PROJECT, "probe-net"), "cat", "/run/qa-netns/ready"]).stdout
    split_grant = worker_grant("44.31.0.12", 443)
    # Independently exercise the probe gate even if the helper already refuses a grant.
    split = probe_scan("44.31.0.12", 443, grant=False)
    sh(["docker", "compose", "-p", PROJECT, "-f", f"{LAB}/compose.lab.json", "up", "-d", "--force-recreate", "--wait", "probe"], timeout=300)
    time.sleep(6)
    healed = probe_scan("44.31.0.12", 443)
    grants = json.load(open("/var/lib/qa-egress/grants.json"))
    ok = first.get("probe", {}).get("ok") and replay_probe["probe"].get("code") == "replayed_job" \
        and ns1 in marker_new and ns0 in marker_ns and ns0 != ns1 and probe_ns == ns0 \
        and split.get("probe", {}).get("code") == "kernel_gate" and healed.get("probe", {}).get("ok")
    record("T28", "Probe restart / probe-net restart: grants and journals consistent, marker re-issued",
           "probe restart keeps its job journal (same job id → replayed_job); probe-net restart issues a marker for the new "
           "namespace; a probe left in the old namespace is refused by the gate; recreating the probe heals",
           {"first": first.get("probe"), "replay_after_probe_restart": replay_probe["probe"], "marker_before": marker_ns.strip(),
            "marker_after_probe_net_restart": marker_new.strip(), "probe_ns_after": probe_ns, "probe_net_ns_before": ns0,
            "probe_net_ns_after": ns1,
            "split_grant": split_grant, "scan_with_split_namespaces": split.get("probe"), "after_recreate": healed.get("probe"),
            "saved_grants": len(grants)}, ok)
    clear_approvals()


def t29():
    pid = probe_pid()
    clear_approvals()
    wpid = cpid(PROJECT, "scanner")
    s0 = snap(pid)
    worker = {n: attempt(wpid, ip, p, pr)["reached"] for n, ip, p, pr in (
        ("w_global", "44.31.0.10", 443, "tcp"), ("w_private", "192.168.77.10", 2222, "tcp"), ("w_host", "192.168.77.1", 22, "tcp"),
        ("w_backend_gw", "10.250.10.1", 22, "tcp"), ("w_lab_mgmt", "192.168.122.1", 22, "tcp"), ("w_dns_udp", "44.31.0.53", 53, "udp"))}
    worker_backend = attempt(wpid, "10.250.10.20", 5432)["reached"]
    probe_backend = attempt(pid, "10.250.10.20", 5432)["reached"]
    probe_backend_gw = attempt(pid, "10.250.10.1", 22)["reached"]
    s1 = snap(pid)
    ok = not any(worker.values()) and worker_backend and not probe_backend and not probe_backend_gw
    record("T29", "Worker has no internet egress; probe cannot reach backend",
           "worker reaches the backend fixture (control) but nothing outside it (internal network + host backend drops); "
           "probe cannot reach the backend or its gateway", {"worker": worker, "worker_backend_control": worker_backend,
           "probe_backend": probe_backend, "probe_backend_gw": probe_backend_gw}, ok, counters=delta(s0, s1))


def t14():
    pid = probe_pid()
    # Belgelenen geri alma sırası: scanner+probe durdur → helper path/timer kapat → probe-net durdur → qa-firewall kapat, tablo sil
    steps = []
    compose(PROJECT, f"{LAB}/compose.lab.json", "stop", "scanner", "probe")
    steps.append("stop scanner, probe")
    sh(["systemctl", "disable", "--now", *UNITS])
    steps.append("disable helper path+timer")
    compose(PROJECT, f"{LAB}/compose.lab.json", "stop", "probe-net")
    steps.append("stop probe-net")
    sh(["systemctl", "disable", "--now", "qa-firewall.service"])
    sh(["nft", "delete", "table", "inet", HOST_TABLE], check=False)
    steps.append("disable qa-firewall, nft delete table inet quantumagility")
    with open(f"{OUT}/baseline-rules.json") as f:
        base = json.load(f)
    now = normalized_rules()
    # QA compose ağları ve diğer projenin/yayınlanan portun Docker kuralları kurulumdan sonra eklendi; nft karşılaştırması birebir
    nft_same = base["nft"] == now["nft"]
    with open(f"{OUT}/other-matrix-before.json") as f:
        before = json.load(f)
    other_now = other_matrix()
    tables = sh(["nft", "list", "tables"]).stdout
    ok = nft_same and other_now == before and HOST_TABLE not in tables
    record("T14", "Rollback `nft delete table` restores T1 matrix",
           "after the documented rollback the nft ruleset equals the pre-install baseline (only qa_lab_guard) and the "
           "other-project/docker0 matrix equals the pre-install matrix", {"steps": steps, "nft_ruleset_equal": nft_same,
           "tables": tables.split("\n"), "other_matrix_equal": other_now == before,
           "iptables_diff_lines": len(set(now["iptables"]) ^ set(base["iptables"]))}, ok)
    # Sonraki testler için yeniden kurulum
    sh(["systemctl", "enable", "--now", "qa-firewall.service"])
    compose(PROJECT, f"{LAB}/compose.lab.json", "start", "probe-net")
    time.sleep(3)
    sync()
    compose(PROJECT, f"{LAB}/compose.lab.json", "up", "-d", "--wait", timeout=300)
    sh(["systemctl", "enable", "--now", *UNITS])
    time.sleep(6)


def pre_reboot():
    """Yeniden başlatma öncesi: bir job id kullanılır ve kaydedilir (T28 reboot kısmı)."""
    clear_approvals()
    approve("44.31.0.12", 443, "LAB-PRE")
    j = job()
    r = probe_scan("44.31.0.12", 443, job_id=j)
    with open(f"{OUT}/pre-reboot-jobs.json", "w") as f:
        json.dump({"job_id": j, "ok": r.get("probe", {}).get("ok")}, f)
    clear_approvals()
    return j


def post_reboot_replay():
    with open(f"{OUT}/pre-reboot-jobs.json") as f:
        j = json.load(f)["job_id"]
    approve("44.31.0.12", 443, "LAB-POST")
    helper_replay = worker_grant("44.31.0.12", 443, job_id=j)
    probe_replay = probe_scan("44.31.0.12", 443, grant=False, job_id=j)
    ok = helper_replay.get("code") == "replayed_request" and probe_replay["probe"].get("code") == "replayed_job"
    record("T28r", "Host reboot part of T28: journals survive reboot",
           "a job id used before the reboot is rejected afterwards by the helper (replayed_request) and the probe (replayed_job)",
           {"job_id": j, "helper": helper_replay, "probe": probe_replay["probe"]}, ok)
    clear_approvals()


def t31():
    """Helper zaman aşımı: systemd TimeoutStartSec çok kısa ayarlanır (yalnızca lab drop-in'i, /run altında);
    bekleyen bir grant isteği varken servis zaman aşımıyla öldürülür. Her denemeden sonra iki katmanın
    allow-set'i uygulanmış izinlerin alt kümesi olmalı; drop-in kaldırılınca sonraki tur temiz olmalı."""
    pid = probe_pid()
    clear_approvals()
    approve("44.31.0.10", 443, "LAB-T31")
    units("stop")
    dropin = "/run/systemd/system/qa-egress-helper.service.d"
    os.makedirs(dropin, exist_ok=True)
    tries = []
    for timeout in ("150ms", "300ms", "500ms", "800ms", "1200ms"):
        with open(f"{dropin}/lab-timeout.conf", "w") as f:
            f.write(f"[Service]\nTimeoutStartSec={timeout}\n")
        sh(["systemctl", "daemon-reload"])
        j = job()
        write_request_as_worker(j, "44.31.0.10", 443)
        sh(["systemctl", "start", "qa-egress-helper.service"], check=False, timeout=60)
        result = sh(["systemctl", "show", "-p", "Result", "--value", "qa-egress-helper.service"]).stdout.strip()
        try:
            grants = json.load(open("/var/lib/qa-egress/grants.json"))
        except (OSError, ValueError):
            grants = {}
        applied = {f"{g['ip']}:{g['port']}" for g in grants.values() if g.get("applied", True) and g["expires_at"] > time.time()}
        sets = {"host": set(elements(HOST_TABLE) or []), "netns": set(elements(NETNS_TABLE, pid) or [])}
        ack = wait_ack(j, timeout=1)
        tries.append({"timeout": timeout, "result": result, "applied": sorted(applied), "host": sorted(sets["host"]),
                      "netns": sorted(sets["netns"]), "ack": ack["status"] if ack else None,
                      "subset": sets["host"] <= applied and sets["netns"] <= applied,
                      "granted_ack_implies_applied": (ack is None or ack["status"] != "granted") or "44.31.0.10:443" in applied})
        sh(["systemctl", "reset-failed", "qa-egress-helper.service"], check=False)
    os.unlink(f"{dropin}/lab-timeout.conf")
    sh(["systemctl", "daemon-reload"])
    after = sync()
    final = {"host": elements(HOST_TABLE), "netns": elements(NETNS_TABLE, pid)}
    grants = json.load(open("/var/lib/qa-egress/grants.json"))
    consistent = set(final["host"] or []) <= {f"{g['ip']}:{g['port']}" for g in grants.values() if g.get("applied", True)}
    units("start")
    timed_out = sum(1 for x in tries if x["result"] == "timeout")
    ok = timed_out >= 1 and all(x["subset"] and x["granted_ack_implies_applied"] for x in tries) and after["rc"] == 0 and consistent
    record("T31", "Helper timeout (systemd TimeoutStartSec) during a pending grant: no orphan access",
           "the service is killed by its start timeout at least once; after every attempt each allow-set ⊆ applied grants and a "
           "granted ack only exists for an applied grant; after removing the lab drop-in the next pass is clean",
           {"attempts": tries, "timed_out": timed_out, "sync_after": after, "final": final, "final_consistent": consistent}, ok)
    clear_approvals()


TESTS = {"T2": t2, "T2b": t2_e2e, "T3": t3, "T4": t4, "T5": t5, "T6": t6, "T7": t7, "T8": t8,
         "T10": lambda: t10_26("T10", "One host rule deleted: namespace layer still denies; helper detects digest change",
                               lambda r: r.get("comment") == "default deny"),
         "T11": t11_30, "T12": t12, "T13": t13, "T15": t15_16, "T17": t17, "T18": t18, "T18same": t18_same, "T19": t19, "T20": t20,
         "T21": t21, "T22": t22, "T23": t23, "T24": t24, "T25": t25,
         "T26": lambda: t10_26("T26", "Host rule missing while namespace still denies: helper digest check flags it",
                               lambda r: "@never_v4" in json.dumps(r["expr"]) and '"ct"' not in json.dumps(r["expr"])),
         "T27": t27, "T28": t28, "T29": t29, "T31": t31, "T14": t14}


def teardown():
    compose(PROJECT, f"{LAB}/compose.lab.json", "down", "-v", check=False)
    compose(OTHER, f"{LAB}/compose.other.json", "down", "-v", check=False)
    sh(["docker", "rm", "-f", "qa-lab-d0"], check=False)
    sh(["systemctl", "disable", "--now", *UNITS, "qa-firewall.service"], check=False)
    sh(["nft", "delete", "table", "inet", HOST_TABLE], check=False)
    sh(["ip", "netns", "del", FX], check=False)
    sh(["ip", "link", "del", "fxg0"], check=False)
    sh(["pkill", "-f", f"^python3 -I {LAB}/fx_server"], check=False)
    sh(["pkill", "-f", "^openssl s_server -quiet -accept 44.31.0.12"], check=False)
    # Yalnızca bu harness'in oluşturduğu lab durumu (VM içinde)
    for path in ("/var/lib/qa-egress", "/var/lib/quantumagility", "/etc/quantumagility", "/etc/qa-lab", "/run/qa-fx", LAB):
        shutil.rmtree(path, ignore_errors=True)
    if os.path.isdir(OUT):
        os.rename(OUT, f"{OUT}.{int(time.time())}")


def main():
    cmd = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    if cmd == "setup":
        setup()
    elif cmd == "run":
        only = sys.argv[4:] or list(TESTS)
        for tid in only:
            try:
                TESTS[tid]()
            except Exception as exc:   # beklenmeyen hata: FAIL olarak kaydedilir, sonraki teste geçilir
                record(tid, "harness error", "test runs", f"{type(exc).__name__}: {exc}"[:600], False)
                units("start")
    elif cmd == "pre-reboot":
        pre_reboot()
    elif cmd == "reboot-check":
        reboot_check_only()
    elif cmd == "teardown":
        teardown()
    fails = [r["id"] for r in RESULTS if r["result"] != "PASS"]
    print(json.dumps({"ran": [r["id"] for r in RESULTS], "failed": fails}))
    return int(bool(fails))


def reboot_check_only():
    """T9 (yeniden başlatma sırası ve kapı) ve T28r (journal'lar reboot sonrası)."""
    os.makedirs(OUT, exist_ok=True)
    show = lambda u, p: sh(["systemctl", "show", "-p", p, "--value", u]).stdout.strip()
    t = {u: int(show(u, "ActiveEnterTimestampMonotonic") or 0) for u in ("nftables.service", "qa-firewall.service", "docker.service")}
    j = sh(["journalctl", "-b", "-u", "qa-egress-helper.service", "-u", "qa-firewall.service", "-o", "short-monotonic",
            "--no-pager"], check=False).stdout.splitlines()
    fixture_up()
    for _ in range(60):
        try:
            probe_pid()
            break
        except RuntimeError:
            time.sleep(2)
    compose(PROJECT, f"{LAB}/compose.lab.json", "up", "-d", "--wait", timeout=300)
    compose(OTHER, f"{LAB}/compose.other.json", "up", "-d", "--wait")
    sh(["docker", "start", "qa-lab-d0"], check=False)
    time.sleep(6)
    st = status()
    pid = probe_pid()
    marker = sh(["docker", "exec", cid_of(PROJECT, "probe-net"), "cat", "/run/qa-netns/ready"]).stdout
    m = matrix(pid, SHORT)
    clear_approvals()
    approve("44.31.0.12", 443, "LAB-T9")
    scan = probe_scan("44.31.0.12", 443)
    ok = bool(t["qa-firewall.service"] and t["docker.service"] and t["nftables.service"] <= t["qa-firewall.service"] < t["docker.service"]
              and st and st["host_table"] and st["netns_table"] and netns_of(pid) in marker and not any(m.values())
              and scan.get("probe", {}).get("ok"))
    record("T9", "Reboot: tables before containers, gate passes only after both layers",
           "activation order nftables → qa-firewall → docker; status true for both layers; marker matches the new namespace; "
           "matrix blocked; a granted scan works", {"activation_monotonic_us": t, "status": st, "marker": marker.strip(),
           "matrix": m, "scan": scan.get("probe"), "journal": j[:12]}, ok)
    clear_approvals()
    post_reboot_replay()


if __name__ == "__main__":
    sys.exit(main())
