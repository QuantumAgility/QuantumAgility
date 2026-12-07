#!/usr/bin/env python3
"""Root yetkili host helper: kernel egress allow-list'ini yönetir (v0.18.2).

Güven sınırı: kernel'de bir `IPv4 . TCP port` izni yalnızca şu üçü birlikte sağlanırsa açılır:
  1. Host'ta root ile verilmiş, süreli bir operatör onayı (approve komutu; root'a ait dosya),
  2. Worker'ın job bazlı, tazelik ve replay kontrolünden geçen isteği,
  3. O anki host durumu (adresler, gateway'ler, route, Docker subnet'leri) ile yapılan doğrulama.
Worker'ın isteği tek başına izin oluşturmaz. İzin süresi en fazla job TTL'idir (≤ 180 s) ve
kernel'de element timeout'u olarak uygulanır; helper çökse bile izinler kendiliğinden kapanır.

Hiçbir hata yeni erişim açmaz. Shell kullanılmaz; nft girdisi stdin'den verilir.
Kullanım (root):
  qa_egress_helper.py init | sync | status
  qa_egress_helper.py approve --ip A --port P --days D --reference R --approver NAME
  qa_egress_helper.py revoke --id ID | list
"""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time

# Kurulum düzeni: /usr/local/lib/quantumagility-egress/{qa_egress_helper.py, egress_policy.py, strict_json.py}
# (root'a ait). Geliştirme düzeni: repo kökü bir üst dizindir.
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
from egress_policy import (ACK_SCHEMA, APPROVALS_SCHEMA, HOST_TABLE, MAX_APPROVALS_BYTES, MAX_ELEMENTS,
                           MAX_POLICY_BYTES, MAX_REQUEST_BYTES, NETNS_TABLE, NONCE, REFERENCE, REQUEST_MAX_AGE,
                           REQUEST_MAX_SKEW, REQUEST_SCHEMA, SCAN_BRIDGE, EgressError, EgressPolicy, HostState,
                           canonical_ipv4, render_create, render_elements, render_host_table, render_netns_table,
                           validate_target)
from strict_json import StrictJSONError, strict_loads

WORKER_UID = 65531
REQUEST_NAME = re.compile(r"([1-9][0-9]{0,18})-(grant|release)\.json")
COMMAND_TIMEOUT = 10
MAX_REQUESTS_PER_RUN = 64
JOURNAL_CAPACITY = 1_000_000


class Config:
    def __init__(self, root="/", root_uid=0, worker_uid=WORKER_UID, compose_project="quantumagility-selfhost",
                 netns_service="probe-net"):
        j = lambda *p: os.path.join(root, *p)
        self.policy = j("etc/quantumagility/egress-policy.json")
        self.approvals = j("etc/quantumagility/egress-approvals.json")
        self.requests = j("var/lib/quantumagility/egress/requests")
        self.acks = j("var/lib/quantumagility/egress/acks")
        self.status = j("var/lib/quantumagility/egress-status")
        self.state = j("var/lib/qa-egress")
        self.lock = j("run/qa-egress-helper.lock")
        self.root, self.root_uid, self.worker_uid = root, root_uid, worker_uid
        self.compose_project, self.netns_service = compose_project, netns_service


# --- güvenli dosya işlemleri ------------------------------------------------------------------

def require_trusted(path, root_uid, stop_at="/"):
    """Dosya ve bütün üst dizinleri root'a ait, grup/diğerleri tarafından yazılamaz, sembolik bağlantı yok."""
    current = os.path.abspath(path)
    while True:
        st = os.lstat(current)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != root_uid or st.st_mode & 0o022:
            raise PermissionError(f"untrusted path component: {current}")
        if current == stop_at or current == os.path.dirname(current):
            return
        current = os.path.dirname(current)


def open_dir(path, owner_uid, mode_mask=0o022):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if st.st_uid != owner_uid or st.st_mode & mode_mask:
        os.close(fd)
        raise PermissionError(f"directory has unexpected owner or mode: {path}")
    return fd


def read_bounded(name, limit, owner_uid, dir_fd=None):
    """O_NOFOLLOW ile açar, açtıktan sonra fstat ile tür/sahip/boyut/bağlantı sayısını doğrular."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid or st.st_nlink != 1 or st.st_size > limit:
            raise PermissionError("file has unexpected type, owner, link count or size")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise PermissionError("file too large")
        return data
    finally:
        os.close(fd)


def write_atomic(dir_path, name, data, mode=0o644):
    dfd = os.open(dir_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dfd)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    finally:
        os.close(dfd)


def load_json(data, what):
    try:
        return strict_loads(data)
    except (StrictJSONError, ValueError):
        raise EgressError("invalid_schema", f"{what} is not strict JSON") from None


# --- komut çalıştırma ------------------------------------------------------------------------

class Runner:
    """Komutlar liste argümanlarıyla, shell olmadan, minimal ortamla ve zaman sınırıyla çalışır."""
    ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

    def __call__(self, args, input_text=None, check=True):
        p = subprocess.run(args, input=input_text, capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
                           env=self.ENV, shell=False)
        if check and p.returncode != 0:
            raise RuntimeError(f"{args[0]} failed ({p.returncode})")
        return p


class Helper:
    def __init__(self, config=None, runner=None, now=time.time):
        self.c = config or Config()
        self.run = runner or Runner()
        self.now = now

    # --- girdiler ---
    def policy(self):
        require_trusted(self.c.policy, self.c.root_uid, stop_at=self.c.root)
        return EgressPolicy(load_json(read_bounded(self.c.policy, MAX_POLICY_BYTES, self.c.root_uid), "egress policy"))

    def approvals(self, policy):
        try:
            require_trusted(self.c.approvals, self.c.root_uid, stop_at=self.c.root)
        except FileNotFoundError:
            return []
        doc = load_json(read_bounded(self.c.approvals, MAX_APPROVALS_BYTES, self.c.root_uid), "approvals")
        if not isinstance(doc, dict) or set(doc) != {"schema", "approvals"} or doc["schema"] != APPROVALS_SCHEMA \
                or not isinstance(doc["approvals"], list) or len(doc["approvals"]) > MAX_ELEMENTS:
            raise EgressError("invalid_schema", "approvals document")
        out = []
        for a in doc["approvals"]:
            if not isinstance(a, dict) or set(a) != {"id", "ip", "port", "not_before", "not_after", "approver", "reference"}:
                raise EgressError("invalid_schema", "approval entry")
            canonical_ipv4(a["ip"])
            for k in ("id", "approver", "reference"):
                if type(a[k]) is not str or not REFERENCE.fullmatch(a[k]):
                    raise EgressError("invalid_schema", f"approval {k}")
            for k in ("not_before", "not_after"):
                if type(a[k]) is not int or a[k] < 0:
                    raise EgressError("invalid_schema", f"approval {k}")
            if type(a["port"]) is not int or not 1 <= a["port"] <= 65535:
                raise EgressError("invalid_schema", "approval port")
            if a["not_after"] - a["not_before"] > policy.max_approval_days * 86400 or a["not_after"] <= a["not_before"]:
                raise EgressError("invalid_schema", "approval lifetime")
            out.append(a)
        return out

    # --- host durumu ---
    def host_state(self):
        addrs, ifnets, gateways = set(), {}, set()
        for link in json.loads(self.run(["ip", "-j", "addr"]).stdout or "[]"):
            for a in link.get("addr_info", []):
                if a.get("family") == "inet":
                    iface = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                    addrs.add(iface.ip)
                    ifnets.setdefault(link["ifname"], []).append(iface.network)
        for r in json.loads(self.run(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout or "[]"):
            if r.get("gateway"):
                gateways.add(ipaddress.ip_address(r["gateway"]))
        docker = []
        ids = self.run(["docker", "network", "ls", "-q"]).stdout.split()
        if ids:
            for info in json.loads(self.run(["docker", "network", "inspect", *ids]).stdout or "[]"):
                for cfg in (info.get("IPAM") or {}).get("Config") or []:
                    if cfg.get("Subnet") and ":" not in cfg["Subnet"]:
                        docker.append(ipaddress.ip_network(cfg["Subnet"]))

        def route_lookup(ip):
            rows = json.loads(self.run(["ip", "-j", "-4", "route", "get", str(ip)]).stdout or "[]")
            if len(rows) != 1:
                return ("unknown", None)
            return (rows[0].get("type", "unicast"), rows[0].get("dev"))
        return HostState(addrs, ifnets, docker, route_lookup, gateways)

    def netns_pid(self, policy):
        """probe-net container'ının PID'i; container ve namespace içeriği ayrıca doğrulanır."""
        ids = self.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={self.c.compose_project}",
                        "--filter", f"label=com.docker.compose.service={self.c.netns_service}"]).stdout.split()
        if len(ids) != 1:
            raise EgressError("netns_unavailable", "expected exactly one running probe-net container")
        info = json.loads(self.run(["docker", "inspect", ids[0]]).stdout)[0]
        pid = info["State"]["Pid"]
        if not info["State"]["Running"] or type(pid) is not int or pid <= 1:
            raise EgressError("netns_unavailable")
        addrs = json.loads(self.run(["nsenter", "--target", str(pid), "--net", "--", "ip", "-j", "-4", "addr"]).stdout or "[]")
        local = {a["local"] for link in addrs for a in link.get("addr_info", []) if a.get("family") == "inet"}
        if str(policy.probe_ip) not in local:
            raise EgressError("netns_unavailable", "probe address not in probe-net namespace")
        return pid

    def scan_bridge_members(self):
        out = self.run(["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={self.c.compose_project}"]).stdout.split()
        members = None
        for info in json.loads(self.run(["docker", "network", "inspect", *out]).stdout or "[]") if out else []:
            if (info.get("Options") or {}).get("com.docker.network.bridge.name") == SCAN_BRIDGE:
                members = len(info.get("Containers") or {})
        return members

    # --- nft ---
    def nft(self, text, pid=None):
        if not text:
            return
        args = ["nft", "-f", "-"] if pid is None else ["nsenter", "--target", str(pid), "--net", "--", "nft", "-f", "-"]
        self.run(args, input_text=text)

    def table_digest(self, family_table, pid=None):
        """Tablonun handle ve sayaçlardan arındırılmış yapısının SHA-256'sı; tablo yoksa None."""
        prefix = [] if pid is None else ["nsenter", "--target", str(pid), "--net", "--"]
        p = self.run([*prefix, "nft", "-j", "list", "table", *family_table.split()], check=False)
        if p.returncode != 0:
            return None
        try:
            items = json.loads(p.stdout)["nftables"]
        except (ValueError, KeyError):
            return None

        def clean(o):
            if isinstance(o, dict):
                if "counter" in o and isinstance(o["counter"], dict):
                    return {"counter": None}
                return {k: clean(v) for k, v in o.items() if k not in ("handle", "elem", "metainfo")}
            if isinstance(o, list):
                return [clean(x) for x in o]
            return o
        body = [clean(i) for i in items if "metainfo" not in i]
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def set_elements(self, family_table, pid=None):
        """Bir katmanın allow-set'indeki (ip, port) çiftleri; okunamazsa None."""
        prefix = [] if pid is None else ["nsenter", "--target", str(pid), "--net", "--"]
        p = self.run([*prefix, "nft", "-j", "list", "set", *family_table.split(), "allow"], check=False)
        if p.returncode != 0:
            return None
        try:
            items = json.loads(p.stdout)["nftables"]
            pairs = set()
            for item in items:
                for e in (item.get("set") or {}).get("elem", []):
                    val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                    ip, port = val["concat"]
                    pairs.add((str(ipaddress.IPv4Address(ip)), int(port)))
            return pairs
        except (ValueError, KeyError, TypeError):
            return None

    def reconcile_elements(self, grants, pid, now):
        """Değişmez: her katmanın allow-set'i aktif izinlerin alt kümesidir. Kısmi hata, çökme veya
        elle eklenmiş elementler bu turda silinir; silinemeyen bir sonraki turda tekrar denenir."""
        active = {(g["ip"], g["port"]) for g in grants.values() if g["expires_at"] > now}
        layers = [(f"inet {HOST_TABLE}", None)] + ([(f"inet {NETNS_TABLE}", pid)] if pid is not None else [])
        clean = True
        for table, target in layers:
            present = self.set_elements(table, target)
            if present is None:
                clean = False
                continue
            for ip, port in sorted(present - active):
                try:
                    self.nft(render_elements(table, [(ipaddress.IPv4Address(ip), port, 1)], delete=True), target)
                except Exception:
                    clean = False
        for table, target in layers:
            present = self.set_elements(table, target)
            clean = clean and present is not None and not (present - active)
        return clean

    def table_ok(self, family_table, baseline_name, pid=None):
        """Mevcut tablo, kurulumda kaydedilen referans yapıyla birebir aynı mı?"""
        digest = self.table_digest(family_table, pid)
        try:
            baseline = read_bounded(self.state_file(baseline_name), 128, self.c.root_uid).decode().strip()
        except (FileNotFoundError, PermissionError):
            return False
        return digest is not None and digest == baseline

    def install(self, text, family_table, baseline_name, grants, pid=None):
        """Tabloyu atomik olarak yeniden kurar, referans özeti kaydeder, aktif izinleri kalan süreyle geri ekler."""
        self.nft(render_create(text, family_table), pid)
        digest = self.table_digest(family_table, pid)
        if digest is None:
            raise RuntimeError("table not present after install")
        write_atomic(self.c.state, baseline_name, digest.encode(), 0o600)
        now = int(self.now())
        # Yalnızca uygulanmış (ack'i verilebilmiş) izinler geri eklenir; çökmüş grant'ın kaydı canlandırılmaz
        active = [(ipaddress.IPv4Address(g["ip"]), g["port"], min(g["expires_at"] - now, 180))
                  for g in grants.values() if g["expires_at"] - now >= 1 and g.get("applied", True)]
        self.nft(render_elements(family_table, active), pid)

    # --- durum dosyaları ---
    def state_file(self, name):
        return os.path.join(self.c.state, name)

    def load_grants(self):
        try:
            data = read_bounded(self.state_file("grants.json"), 1 << 20, self.c.root_uid)
        except FileNotFoundError:
            return {}
        doc = load_json(data, "grants")
        return {int(k): v for k, v in doc.items()}

    def save_grants(self, grants):
        write_atomic(self.c.state, "grants.json", json.dumps({str(k): v for k, v in sorted(grants.items())}).encode(), 0o600)

    def journal_claim(self, job_id):
        path = self.state_file("jobs.journal")
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != self.c.root_uid or st.st_mode & 0o077:
                raise PermissionError("journal has unexpected owner or mode")
            data = b""
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                data += chunk
            if data and not data.endswith(b"\n"):
                raise EgressError("journal_error")
            seen = set()
            for line in data.split(b"\n")[:-1] if data else []:
                if not re.fullmatch(rb"[1-9][0-9]{0,18}", line):
                    raise EgressError("journal_error")
                seen.add(int(line))
            if job_id in seen:
                raise EgressError("replayed_request")
            if len(seen) >= JOURNAL_CAPACITY:
                raise EgressError("journal_capacity")
            os.write(fd, f"{job_id}\n".encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def ack(self, job_id, kind, nonce, status, code="", ip=None, port=None, expires_at=None):
        doc = {"schema": ACK_SCHEMA, "job_id": job_id, "kind": kind, "nonce": nonce, "status": status, "code": code,
               "ip": ip, "port": port, "expires_at": expires_at}
        write_atomic(self.c.acks, f"{job_id}-{kind}.json", json.dumps(doc, sort_keys=True).encode(), 0o644)

    # --- istek işleme ---
    def parse_request(self, name, dfd):
        m = REQUEST_NAME.fullmatch(name)
        if not m:
            raise EgressError("invalid_name")
        doc = load_json(read_bounded(name, MAX_REQUEST_BYTES, self.c.worker_uid, dir_fd=dfd), "request")
        if not isinstance(doc, dict) or set(doc) != {"schema", "kind", "job_id", "ip", "port", "requested_at", "nonce"}:
            raise EgressError("invalid_schema", "request fields")
        if doc["schema"] != REQUEST_SCHEMA or doc["kind"] != m.group(2) or type(doc["job_id"]) is not int \
                or doc["job_id"] != int(m.group(1)) or not 1 <= doc["job_id"] <= 2**63 - 1:
            raise EgressError("invalid_schema", "request identity")
        if type(doc["nonce"]) is not str or not NONCE.fullmatch(doc["nonce"]):
            raise EgressError("invalid_schema", "nonce")
        if type(doc["requested_at"]) is not int:
            raise EgressError("invalid_schema", "requested_at")
        canonical_ipv4(doc["ip"])
        if type(doc["port"]) is not int or not 1 <= doc["port"] <= 65535:
            raise EgressError("invalid_schema", "port")
        return doc

    def grant(self, req, policy, approvals, host, pid, grants):
        now = int(self.now())
        age = now - req["requested_at"]
        if age > REQUEST_MAX_AGE or age < -REQUEST_MAX_SKEW:
            raise EgressError("stale_request")
        # "Önce yak": aynı job ID için ikinci bir izin isteği (replay) hiçbir koşulda açılmaz
        self.journal_claim(req["job_id"])
        approval = next((a for a in approvals if a["ip"] == req["ip"] and a["port"] == req["port"]
                         and a["not_before"] <= now < a["not_after"]), None)
        if approval is None:
            raise EgressError("not_approved")
        ip, port = validate_target(req["ip"], req["port"], policy, host)
        if self.scan_bridge_members() != 1:
            raise EgressError("scan_bridge_not_exclusive")
        if any((g["ip"], g["port"]) == (str(ip), port) for g in grants.values()):
            raise EgressError("shared_grant")
        ttl = min(policy.job_ttl, approval["not_after"] - now)
        element = [(ip, port, ttl)]
        # Write-ahead: izin kaydı element kernel'e girmeden önce `applied: false` olarak diske yazılır; iki katman
        # eklendikten sonra `applied: true` kaydedilir ve ancak ondan sonra ack yazılır. Helper arada öldürülürse
        # (lab T20, SIGKILL) kernel'de kayıtsız element kalmaz; `applied: false` kayıt bir sonraki turda
        # elementleriyle birlikte silinir ve tablo yeniden kurulurken asla geri eklenmez (ack hiç verilmedi).
        grants[req["job_id"]] = {"ip": str(ip), "port": port, "nonce": req["nonce"], "approval": approval["id"],
                                 "expires_at": now + ttl, "applied": False}
        try:
            self.save_grants(grants)
        except OSError:
            del grants[req["job_id"]]
            raise
        try:
            self.nft(render_elements(f"inet {NETNS_TABLE}", element), pid)
            self.nft(render_elements(f"inet {HOST_TABLE}", element))
        except Exception:
            pending = self.load_cleanup()
            pending.add((str(ip), port))
            self.save_cleanup(pending)
            del grants[req["job_id"]]
            self.save_grants(grants)
            self.finish_cleanup(pending, pid)
            raise EgressError("apply_failed") from None
        grants[req["job_id"]]["applied"] = True
        self.save_grants(grants)
        return now + ttl

    def release(self, req, pid, grants):
        g = grants.get(req["job_id"])
        if not g or g["nonce"] != req["nonce"] or g["ip"] != req["ip"] or g["port"] != req["port"]:
            raise EgressError("unknown_grant")
        pair = (g["ip"], g["port"])
        if any(j != req["job_id"] and (o["ip"], o["port"]) == pair for j, o in grants.items()):
            raise EgressError("shared_grant")
        pending = self.load_cleanup()
        pending.add(pair)
        self.save_cleanup(pending)
        del grants[req["job_id"]]
        self.save_grants(grants)
        if not self.finish_cleanup(pending, pid):
            raise EgressError("cleanup_unverified")

    def load_cleanup(self):
        try:
            doc = load_json(read_bounded(self.state_file("cleanup.json"), 1 << 20, self.c.root_uid), "cleanup")
        except FileNotFoundError:
            return set()
        if not isinstance(doc, dict) or set(doc) != {"pairs"} or not isinstance(doc["pairs"], list):
            raise EgressError("invalid_cleanup")
        pairs = set()
        for row in doc["pairs"]:
            if not isinstance(row, list) or len(row) != 2 or type(row[1]) is not int or not 1 <= row[1] <= 65535:
                raise EgressError("invalid_cleanup")
            pairs.add((str(canonical_ipv4(row[0], "cleanup ip")), row[1]))
        return pairs

    def save_cleanup(self, pending):
        write_atomic(self.c.state, "cleanup.json", json.dumps({"pairs": sorted(pending)}).encode(), 0o600)

    def finish_cleanup(self, pending, pid):
        if not pending:
            return True
        if pid is None:
            return False
        for pair in sorted(pending):
            self.remove_elements([(ipaddress.IPv4Address(pair[0]), pair[1])], pid)
            for table, target in ((f"inet {HOST_TABLE}", None), (f"inet {NETNS_TABLE}", pid)):
                present = self.set_elements(table, target)
                if present is None or pair in present:
                    return False
                prefix = [] if target is None else ["nsenter", "--target", str(target), "--net", "--"]
                result = self.run([*prefix, "conntrack", "-L", "-p", "tcp", "-s", str(self.policy().probe_ip),
                                   "-d", pair[0], "--dport", str(pair[1])], check=False)
                if result.returncode != 0 or result.stdout.strip():
                    return False
        self.save_cleanup(set())
        return True

    def remove_elements(self, pairs, pid):
        """Elementleri iki katmandan da siler ve yalnızca ilgili akışların conntrack kayıtlarını temizler
        (global conntrack flush yapılmaz)."""
        layers = [(f"inet {HOST_TABLE}", None)] + ([(f"inet {NETNS_TABLE}", pid)] if pid is not None else [])
        for ip, port in pairs:
            for table, target in layers:
                try:
                    self.nft(render_elements(table, [(ip, port, 1)], delete=True), target)
                except Exception:
                    pass
                prefix = [] if target is None else ["nsenter", "--target", str(target), "--net", "--"]
                try:
                    self.run([*prefix, "conntrack", "-D", "-p", "tcp", "-s", str(self.policy().probe_ip), "-d", str(ip), "--dport", str(port)], check=False)
                except Exception:
                    pass

    # --- komutlar ---
    def init(self, policy=None):
        with self.locked():
            policy = policy or self.policy()
            pending = self.load_cleanup()
            grants = {j: g for j, g in self.load_grants().items() if (g["ip"], g["port"]) not in pending}
            self.install(render_host_table(policy), f"inet {HOST_TABLE}", "host.baseline", grants)

    def sync(self):
        """Tek uzlaştırma turu. Politika okunamazsa bütün izinler kapatılır."""
        with self.locked():
            try:
                policy = self.policy()
            except Exception:
                self.close_all()
                raise
            try:
                grants = self.load_grants()
                pending = self.load_cleanup()
            except Exception:
                self.close_all()
                self.write_status(policy, False, False, None)
                raise
            if pending:
                grants = {j: g for j, g in grants.items() if (g["ip"], g["port"]) not in pending}
                self.save_grants(grants)
            now = int(self.now())
            crashed = [j for j, g in grants.items() if not g.get("applied", True)]
            pid = None
            try:
                pid = self.netns_pid(policy)
            except EgressError:
                pid = None
            try:
                approvals = self.approvals(policy)
            except Exception:
                # Onay dosyası değiştirilmiş/güvenilmez: mevcut izinler de kapatılır (fail-closed)
                self.close_all()
                pending.update((g["ip"], g["port"]) for g in grants.values())
                self.save_cleanup(pending)
                self.save_grants({})
                self.write_status(policy, False, False, pid)
                raise
            valid_ids = {a["id"] for a in approvals if a["not_before"] <= now < a["not_after"]}
            retired = {j for j, g in grants.items() if j in crashed or g["expires_at"] <= now or g["approval"] not in valid_ids}
            if retired:
                pending.update((grants[j]["ip"], grants[j]["port"]) for j in retired)
                self.save_cleanup(pending)
                grants = {j: g for j, g in grants.items() if (g["ip"], g["port"]) not in pending}
                self.save_grants(grants)
            # Eksik veya değiştirilmiş tablo atomik olarak yeniden kurulur; PartOf= varsayılmaz
            host_ok = self.table_ok(f"inet {HOST_TABLE}", "host.baseline")
            if not host_ok:
                # Kurulum hatası "katman yok" olarak işlenir: istekler reddedilir, durum false yazılır
                try:
                    self.install(render_host_table(policy), f"inet {HOST_TABLE}", "host.baseline", grants)
                    host_ok = self.table_ok(f"inet {HOST_TABLE}", "host.baseline")
                except (RuntimeError, OSError, subprocess.SubprocessError):
                    host_ok = False
            netns_ok = pid is not None and self.table_ok(f"inet {NETNS_TABLE}", "netns.baseline", pid)
            if pid is not None and not netns_ok:
                try:
                    self.install(render_netns_table(), f"inet {NETNS_TABLE}", "netns.baseline", grants, pid)
                    netns_ok = self.table_ok(f"inet {NETNS_TABLE}", "netns.baseline", pid)
                except (RuntimeError, OSError, subprocess.SubprocessError):
                    netns_ok = False
            elements_clean = self.reconcile_elements(grants, pid, now) and self.finish_cleanup(pending, pid)
            if host_ok and netns_ok and elements_clean:
                self.process_requests(policy, approvals, pid, grants)
            else:
                self.reject_pending("enforcement_unavailable")
            self.save_grants(grants)
            self.prune_acks(now)
            elements_clean = elements_clean and not self.load_cleanup()
            self.write_status(policy, host_ok and elements_clean, netns_ok and elements_clean, pid)
            return host_ok and netns_ok and elements_clean

    def process_requests(self, policy, approvals, pid, grants):
        dfd = open_dir(self.c.requests, self.c.worker_uid, mode_mask=0o077)
        try:
            names = sorted(os.listdir(dfd))[:MAX_REQUESTS_PER_RUN]
            host = None
            for name in names:
                if name.startswith("."):
                    continue
                job_id, kind, nonce = None, None, ""
                m = REQUEST_NAME.fullmatch(name)
                if m:
                    job_id, kind = int(m.group(1)), m.group(2)
                try:
                    req = self.parse_request(name, dfd)
                    nonce = req["nonce"]
                    if kind == "grant":
                        if self.load_cleanup():
                            raise EgressError("cleanup_unverified")
                        host = host or self.host_state()
                        expires = self.grant(req, policy, approvals, host, pid, grants)
                        self.ack(job_id, kind, nonce, "granted", ip=req["ip"], port=req["port"], expires_at=expires)
                    else:
                        self.release(req, pid, grants)
                        self.ack(job_id, kind, nonce, "released", ip=req["ip"], port=req["port"])
                except (EgressError, PermissionError, OSError, ValueError, RuntimeError) as exc:
                    code = exc.code if isinstance(exc, EgressError) else "invalid_request"
                    if job_id is not None:
                        self.ack(job_id, kind, nonce, "denied", code=code)
                finally:
                    try:
                        os.unlink(name, dir_fd=dfd)
                    except OSError:
                        pass
        finally:
            os.close(dfd)

    def prune_acks(self, now, max_age=3600):
        dfd = open_dir(self.c.acks, self.c.root_uid)
        try:
            for name in os.listdir(dfd):
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    if now - st.st_mtime > max_age:
                        os.unlink(name, dir_fd=dfd)
                except OSError:
                    pass
        finally:
            os.close(dfd)

    def reject_pending(self, code):
        try:
            dfd = open_dir(self.c.requests, self.c.worker_uid, mode_mask=0o077)
        except OSError:
            return
        try:
            for name in os.listdir(dfd):
                m = REQUEST_NAME.fullmatch(name)
                if m:
                    self.ack(int(m.group(1)), m.group(2), "", "denied", code=code)
                try:
                    os.unlink(name, dir_fd=dfd)
                except OSError:
                    pass
        finally:
            os.close(dfd)

    def close_all(self):
        """Politika okunamadığında: iki katmandaki bütün izin elementleri silinir (fail-closed)."""
        try:
            self.run(["nft", "flush", "set", "inet", HOST_TABLE, "allow"], check=False)
        except Exception:
            pass
        try:
            ids = self.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={self.c.netns_service}"]).stdout.split()
            for cid in ids:
                pid = json.loads(self.run(["docker", "inspect", cid]).stdout)[0]["State"]["Pid"]
                self.run(["nsenter", "--target", str(int(pid)), "--net", "--", "nft", "flush", "set", "inet", NETNS_TABLE, "allow"], check=False)
        except Exception:
            pass

    def write_status(self, policy, host_ok, netns_ok, pid):
        digest = hashlib.sha256((render_host_table(policy) + render_netns_table()).encode()).hexdigest()
        doc = {"schema": "qa-egress-status-1", "checked_at": int(self.now()), "host_table": host_ok,
               "netns_table": netns_ok, "ruleset_sha256": digest}
        write_atomic(self.c.status, "status.json", json.dumps(doc, sort_keys=True).encode(), 0o644)

    def locked(self):
        helper = self

        class _Lock:
            def __enter__(self):
                self.fd = os.open(helper.c.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                fcntl.flock(self.fd, fcntl.LOCK_EX)
                return self

            def __exit__(self, *exc):
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)
        return _Lock()

    # --- operatör ---
    def approve(self, ip, port, days, reference, approver):
        with self.locked():
            policy = self.policy()
            if type(days) is not int or not 1 <= days <= policy.max_approval_days:
                raise EgressError("invalid_schema", "days")
            for v in (reference, approver):
                if not REFERENCE.fullmatch(v):
                    raise EgressError("invalid_schema", "reference/approver")
            validate_target(ip, port, policy, self.host_state())
            approvals = self.approvals(policy)
            if len(approvals) >= MAX_ELEMENTS:
                raise EgressError("too_many_elements")
            now = int(self.now())
            entry = {"id": f"a-{secrets.token_hex(6)}", "ip": ip, "port": port, "not_before": now,
                     "not_after": now + days * 86400, "approver": approver, "reference": reference}
            self._write_approvals([*approvals, entry])
            return entry

    def revoke(self, approval_id):
        with self.locked():
            policy = self.policy()
            approvals = self.approvals(policy)
            keep = [a for a in approvals if a["id"] != approval_id]
            if len(keep) == len(approvals):
                raise EgressError("unknown_approval")
            gone = [a for a in approvals if a["id"] == approval_id][0]
            try:
                pid = self.netns_pid(policy)
            except EgressError:
                pid = None
            grants = self.load_grants()
            pending = self.load_cleanup()
            pending.add((gone["ip"], gone["port"]))
            self.save_cleanup(pending)
            self._write_approvals(keep)
            grants = {j: g for j, g in grants.items() if (g["ip"], g["port"]) not in pending}
            self.save_grants(grants)
            if not self.finish_cleanup(pending, pid):
                self.write_status(policy, False, False, pid)
                raise EgressError("cleanup_unverified")

    def _write_approvals(self, approvals):
        doc = {"schema": APPROVALS_SCHEMA, "approvals": approvals}
        write_atomic(os.path.dirname(self.c.approvals), os.path.basename(self.c.approvals),
                     json.dumps(doc, sort_keys=True, indent=1).encode(), 0o644)


def main(argv=None):
    parser = argparse.ArgumentParser(description="QuantumAgility egress helper (root)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("init", "sync", "status", "list"):
        sub.add_parser(name)
    a = sub.add_parser("approve")
    a.add_argument("--ip", required=True); a.add_argument("--port", type=int, required=True)
    a.add_argument("--days", type=int, required=True); a.add_argument("--reference", required=True)
    a.add_argument("--approver", required=True)
    r = sub.add_parser("revoke"); r.add_argument("--id", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    # Root, root olmayan birinin yazabildiği koddan çalışmaz (yetki yükseltme yolu olurdu)
    import egress_policy as _ep, strict_json as _sj
    try:
        for module_path in (os.path.abspath(__file__), _ep.__file__, _sj.__file__):
            require_trusted(os.path.realpath(module_path), 0)
    except PermissionError as exc:
        print(f"refused: helper code is not root-owned and protected ({exc})", file=sys.stderr)
        return 2
    os.umask(0o022)
    h = Helper()
    try:
        if args.cmd == "init":
            h.init()
        elif args.cmd == "sync":
            return 0 if h.sync() else 1
        elif args.cmd == "status":
            print(read_bounded(os.path.join(h.c.status, "status.json"), 4096, 0).decode())
        elif args.cmd == "list":
            for x in h.approvals(h.policy()):
                print(json.dumps(x, sort_keys=True))
        elif args.cmd == "approve":
            print(json.dumps(h.approve(args.ip, args.port, args.days, args.reference, args.approver), sort_keys=True))
        elif args.cmd == "revoke":
            h.revoke(args.id)
    except (EgressError, PermissionError, OSError, RuntimeError) as exc:
        print(f"refused: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
