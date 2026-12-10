"""Credential-free probe servisi (v0.18.2 geliştirme; production'da henüz bağlı değildir).

Probe veritabanı, broker veya Django içermez. Tek iş parçacıklı çalışır: bir bağlantı, bir istek.
Her istek için politika dosyası yeniden okunur; istekteki özet eşleşmezse reddedilir.
Yürütmenin tamamı tek bir monotonic deadline altındadır (PROBE_BUDGET_SECONDS).
"""
import os
import re
import select
import socket
import stat
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from netpolicy import NetworkPolicyError, TargetDenied, check_target, load_policy, policy_record
from sni import SNIError, normalize_server_name
from sshkeys import canonical_host_key, known_hosts_file
from scanner import VERSION, tls_scan, ssh_scan
from probe_ipc import (MAX_REQUEST, MAX_RESPONSE, PROBE_BUDGET_SECONDS, PROBE_UID, REQUEST_FIELDS, SOCKET_GID,
                       SOCKET_PATH, WORKER_UID, context_of, peer_uid, receive, send)

POLICY_PATH = "/etc/qa/network-policy.json"
NETNS_MARKER = "/run/qa-netns/ready"
EGRESS_STATUS = "/run/qa-egress-status/status.json"
STATUS_MAX_AGE = 30
REPLAY_PATH = "/var/lib/qa-probe/replay.journal"
REPLAY_CAPACITY = 1_000_000
REQUEST_TIMEOUT_SECONDS = 5
SEND_TIMEOUT_SECONDS = 10


class RequestRejected(Exception):
    """İstek sabit bir hata koduyla reddedilir; kod istemciye gönderilir."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def probe_budget():
    # Test ortamı süreyi yalnızca kısaltabilir; varsayılandan uzun bir değer kabul edilmez
    try:
        value = int(os.environ.get("QA_PROBE_BUDGET_SECONDS", PROBE_BUDGET_SECONDS))
    except ValueError:
        return PROBE_BUDGET_SECONDS
    return min(max(value, 5), PROBE_BUDGET_SECONDS)


def _read_root_file(path, limit=4096, owner=0):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or st.st_size > limit:
            raise PermissionError("unexpected marker file")
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def kernel_gate(now=None, marker=NETNS_MARKER, status=EGRESS_STATUS, owner=0):
    """İki kernel katmanının yerinde olduğuna dair fail-closed ön kontrol (enforcement değildir).

    - probe-net, kurallarını yükledikten sonra kendi namespace kimliğiyle bir işaret yazar; işaret
      probe'un namespace'ine ait değilse (eski namespace, yeniden başlatma) istek reddedilir.
    - Root helper son STATUS_MAX_AGE saniye içinde iki tabloyu da doğrulamış olmalıdır.
    Asıl engelleme kernel'dedir; bu kontrol başarısızsa probe hiçbir bağlantı denemez.
    """
    mode = os.environ.get("QA_PROBE_KERNEL_GATE", "required")
    if mode == "fixture-disabled":
        return
    if mode != "required":
        raise RequestRejected("kernel_gate")
    from strict_json import strict_loads
    try:
        ready = strict_loads(_read_root_file(marker, owner=owner))
        state = strict_loads(_read_root_file(status, owner=owner))
        own = os.readlink("/proc/self/ns/net")
    except (OSError, ValueError):
        raise RequestRejected("kernel_gate") from None
    now = time.time() if now is None else now
    if (not isinstance(ready, dict) or ready.get("schema") != "qa-netns-ready-1" or ready.get("table") != "qa_netns"
            or ready.get("netns") != own):
        raise RequestRejected("kernel_gate")
    checked = state.get("checked_at") if isinstance(state, dict) else None
    if (not isinstance(state, dict) or state.get("schema") != "qa-egress-status-1" or state.get("host_table") is not True
            or state.get("netns_table") is not True or type(checked) is not int or not 0 <= now - checked <= STATUS_MAX_AGE):
        raise RequestRejected("kernel_gate")


def validate(request, policy):
    """İsteği yapı, tip ve politika açısından doğrular; (karar, ssh anahtarı) döndürür."""
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError("invalid request fields")
    if type(request["job_id"]) is not int or not 1 <= request["job_id"] <= 2**63 - 1:
        raise ValueError("invalid job id")
    if request["mode"] not in ("tls", "ssh"):
        raise ValueError("invalid mode")
    for key in ("ip", "server_name", "ssh_host_key", "ssh_host_key_sha256", "policy_sha256"):
        if type(request[key]) is not str:
            raise ValueError("invalid field type")
    if type(request["port"]) is not int or type(request["allow_private"]) is not bool:
        raise ValueError("invalid field type")
    if not re.fullmatch("[0-9a-f]{64}", request["policy_sha256"]) or request["policy_sha256"] != policy.sha256:
        raise RequestRejected("policy_mismatch")
    decision = check_target(request["ip"], request["port"], policy, allow_private=request["allow_private"])
    # Private olmayan hedef için private onay iddiası tutarsızdır
    if request["allow_private"] and decision.category != "private":
        raise ValueError("private approval for non-private target")
    if (normalize_server_name(request["server_name"]) or "") != request["server_name"]:
        raise ValueError("noncanonical SNI")
    key = None
    if request["mode"] == "ssh":
        if request["server_name"]:
            raise ValueError("SSH SNI not supported")
        key = canonical_host_key(request["ssh_host_key"])
        if key.openssh != request["ssh_host_key"] or key.fingerprint != request["ssh_host_key_sha256"]:
            raise ValueError("noncanonical SSH key")
    elif request["ssh_host_key"] or request["ssh_host_key_sha256"]:
        raise ValueError("unexpected SSH key")
    return decision, key


def execute(request, policy, deadline=None, cancel=None):
    decision, key = validate(request, policy)
    deadline = time.monotonic() + probe_budget() if deadline is None else deadline
    ip, port = request["ip"], request["port"]
    with known_hosts_file(ip, port, key) if key else nullcontext() as path:
        if key:
            result = ssh_scan(ip, port, path, deadline=deadline,cancel=cancel)
        else:
            result = tls_scan(ip, port, server_name=request["server_name"], deadline=deadline,cancel=cancel)
    return {"version": VERSION, "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": request["mode"], "target": ip, "port": port, "execution_context": "managed",
            "network_policy": {**policy_record(policy), "address_class": decision.category,
                               "private_approved": request["allow_private"]}, "result": result}


class ReplayJournal:
    """Kalıcı ve sınırlı job ID kaydı.

    Job ID, tarama başlamadan ÖNCE eklenir ve fsync edilir ("önce yak, sonra kullan"); restart
    sonrasında aynı ID tekrar kabul edilmez. Satır biçimi: ondalık ID + "\\n". Bozuk satır veya
    beklenmeyen dosya türü servisin başlamasını engeller (fail-closed). Kapasite dolunca yeni
    istekler reddedilir; journal'ı yalnızca operatör, servis durmuşken döndürebilir.
    Veritabanı yedekten geri yüklenirse job ID'leri tekrar kullanılabilir: bu durumda yeni job'lar
    "replayed_job" ile reddedilir ve journal'ın bilinçli olarak döndürülmesi gerekir.
    """

    def __init__(self, path, capacity=REPLAY_CAPACITY):
        self.path, self.capacity = path, capacity
        directory = os.path.dirname(path)
        d = os.lstat(directory)
        if not stat.S_ISDIR(d.st_mode) or d.st_uid != os.getuid() or d.st_mode & 0o077:
            raise PermissionError("replay directory must be a 0700 directory owned by the probe")
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        self.fd = os.open(path, flags, 0o600)
        st = os.fstat(self.fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise PermissionError("replay journal must be a 0600 regular file owned by the probe")
        self.seen = set()
        data = b""
        while True:
            chunk = os.read(self.fd, 1 << 20)
            if not chunk:
                break
            data += chunk
            if len(data) > (capacity + 1) * 21:
                raise ValueError("replay journal exceeds capacity")
        if data and not data.endswith(b"\n"):
            raise ValueError("replay journal has a partial line")
        for line in data.split(b"\n")[:-1] if data else []:
            if not re.fullmatch(rb"[1-9][0-9]{0,18}", line) or int(line) > 2**63 - 1:
                raise ValueError("replay journal has an invalid line")
            self.seen.add(int(line))

    def claim(self, job_id):
        if job_id in self.seen:
            raise RequestRejected("replayed_job")
        if len(self.seen) >= self.capacity:
            raise RequestRejected("replay_capacity")
        try:
            os.write(self.fd, f"{job_id}\n".encode("ascii"))
            os.fsync(self.fd)
        except OSError:
            raise RequestRejected("replay_journal_error") from None
        self.seen.add(job_id)


def prepare_socket(path):
    """Socket dizinini doğrular ve yalnızca probe'a ait eski bir socket'i kaldırır."""
    directory = os.path.dirname(path)
    d = os.lstat(directory)
    if (not stat.S_ISDIR(d.st_mode) or d.st_uid != os.getuid() or d.st_gid != SOCKET_GID
            or stat.S_IMODE(d.st_mode) != 0o750):
        raise PermissionError("socket directory must be 0750, owned by the probe and the socket group")
    try:
        s = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISSOCK(s.st_mode) and s.st_uid == os.getuid():
        os.unlink(path)
        return
    # Sembolik bağlantı, normal dosya veya başka birine ait socket: dokunulmaz, başlatma durur
    raise PermissionError("unexpected file at socket path")


def peer_closed(conn):
    """İstemci bağlantıyı kapattıysa True. Kuyrukta beklerken timeout'a uğrayan worker'ın isteği
    yürütülmez; böylece worker vazgeçtikten sonra ağa bağlantı yapılmaz ve job ID yakılmaz."""
    poller = select.poll()
    poller.register(conn, select.POLLIN | select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0))
    events = poller.poll(0)
    if not events:
        return False
    flags = events[0][1]
    if flags & (select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0)):
        return True
    # Okunabilir: ya fazladan bayt ya da EOF; bekleme olmadan bakılır
    previous = conn.gettimeout()
    conn.settimeout(0)
    try:
        return conn.recv(1, socket.MSG_PEEK) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True
    finally:
        conn.settimeout(previous)


def handle(conn, policy_path, journal, *, expected_peer=WORKER_UID):
    """Tek bir bağlantıyı işler. İstemciye yalnızca report ya da sabit bir hata kodu gönderilir."""
    if peer_uid(conn) != expected_peer:
        return "unauthorized_peer"
    job_id = None
    try:
        try:
            request = receive(conn, MAX_REQUEST, time.monotonic() + REQUEST_TIMEOUT_SECONDS)
        except (ValueError, TimeoutError, OSError):
            raise RequestRejected("invalid_frame") from None
        if isinstance(request, dict) and type(request.get("job_id")) is int:
            job_id = request["job_id"]
        try:
            policy = load_policy(policy_path)
        except (NetworkPolicyError, OSError):
            raise RequestRejected("policy_unavailable") from None
        try:
            validate(request, policy)
        except TargetDenied:
            raise RequestRejected("target_denied") from None
        except RequestRejected:
            raise
        except (ValueError, TypeError, SNIError, NetworkPolicyError):
            raise RequestRejected("invalid_request") from None
        if peer_closed(conn):
            return "peer_gone"
        kernel_gate()
        journal.claim(job_id)
        deadline = time.monotonic() + probe_budget()
        try:
            report = execute(request, policy, deadline, cancel=lambda: peer_closed(conn))
        except Exception:
            raise RequestRejected("probe_internal") from None
        response = {"job_id": job_id, "context": context_of(request), "report": report}
        send(conn, response, MAX_RESPONSE, time.monotonic() + SEND_TIMEOUT_SECONDS)
        return "ok"
    except RequestRejected as rejected:
        try:
            send(conn, {"job_id": job_id, "error": rejected.code}, MAX_REQUEST, time.monotonic() + SEND_TIMEOUT_SECONDS)
        except (OSError, ValueError, TimeoutError):
            pass
        return rejected.code


def serve(path=SOCKET_PATH, policy_path=POLICY_PATH, replay_path=REPLAY_PATH):
    if os.getuid() != PROBE_UID or os.getgid() != SOCKET_GID:
        raise PermissionError("probe must run as PROBE_UID:SOCKET_GID")
    journal = ReplayJournal(replay_path)
    prepare_socket(path)
    # Socket 0660 olarak oluşur (grup: SOCKET_GID); diğerlerinin erişimi yoktur
    os.umask(0o117)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        os.chmod(path, 0o660)
        server.listen(4)
        print("probe ready", flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    outcome = handle(conn, policy_path, journal)
                except Exception:
                    outcome = "probe_internal"
                # Log'a yalnızca sabit sonuç kodu yazılır; istek içeriği ve tanılama yazılmaz
                print(f"probe request outcome={outcome}", flush=True)


def main():
    try:
        serve()
    except Exception as exc:
        # Başlatma reddi sabit biçimde log'lanır (yol veya içerik yazılmaz); süreç sıfır dışı çıkar
        print(f"probe startup refused: {type(exc).__name__}", flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
