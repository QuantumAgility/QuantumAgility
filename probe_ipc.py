"""Worker ile credential-free probe arasındaki sınırlı, tek istekli Unix socket protokolü.

Çerçeve: 4 baytlık big-endian uzunluk + katı JSON (UTF-8). İstek en fazla 16 KiB, yanıt en
fazla 8 MiB. İstek yalnızca sabit alanlar taşır; çalıştırılabilir dosya, yol veya argüman
taşımaz.

Güven modeli:
- Probe veritabanına ve broker'a erişmez; worker'ın private onay iddiasına güvenir. Private
  hedeflerin kernel seviyesinde ayrıca kısıtlanması gerekir (docs/network-enforcement.md).
- Yanıttaki bağlam (context) probe'un kendi beyanıdır. Worker bunu istekle birebir karşılaştırır;
  bu, karışıklık ve hataya karşı korur, ancak ele geçirilmiş bir probe'a karşı bağımsız
  kriptografik attestation DEĞİLDİR.
- Report biçimi scanner.py'nin evidence şemasıyla aynıdır; bağlam report'un dışında taşınır.
"""
import json
import os
import socket
import stat
import struct
import time
from datetime import datetime
from strict_json import strict_loads

MAX_REQUEST = 16384
MAX_RESPONSE = 8 * 1024 * 1024
SOCKET_DIR = "/run/qa-probe"
SOCKET_PATH = SOCKET_DIR + "/probe.sock"

# Ayrı kimlikler: probe süreci, socket'e erişen grup ve kabul edilen tek istemci (worker).
# Web/init gibi diğer uygulama süreçleri 65534 olarak çalışır ve kabul edilmez.
PROBE_UID = 65533
SOCKET_GID = 65532
WORKER_UID = 65531

# Probe bütün yürütme için bu süreyi aşmaz; worker biraz daha uzun bekler
PROBE_BUDGET_SECONDS = 120
WORKER_TIMEOUT_SECONDS = PROBE_BUDGET_SECONDS + 20
CONNECT_TIMEOUT_SECONDS = 5

REPORT_VERSION = "0.2.0"
TLS_GROUPS = ("X25519MLKEM768", "X448MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256")
REQUEST_FIELDS = frozenset({"job_id", "mode", "ip", "port", "server_name", "ssh_host_key",
                            "ssh_host_key_sha256", "policy_sha256", "allow_private"})
# Probe'un döndürebileceği hata kodları; serbest metin (güvenilmeyen tanılama) taşınmaz
ERROR_CODES = frozenset({"invalid_frame", "invalid_request", "policy_unavailable", "policy_mismatch",
                         "target_denied", "replayed_job", "replay_capacity", "replay_journal_error",
                         "probe_internal", "kernel_gate"})


class ProbeError(RuntimeError):
    """Probe'un sabit bir hata koduyla reddettiği istek."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ProbeResponseError(ValueError):
    """Yanıt şema veya bağlam doğrulamasından geçmedi (fail-closed)."""


def encode(value):
    return json.dumps(value, allow_nan=False, separators=(",", ":")).encode("utf-8")


def canonical(value):
    # Karşılaştırma için kanonik bayt biçimi: tipler korunur (True ile 1 farklıdır)
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def receive(sock, limit, deadline, cancel=None):
    def read(n):
        data = bytearray()
        while len(data) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("IPC deadline")
            if cancel is not None and cancel():
                raise InterruptedError("probe request cancelled")
            sock.settimeout(min(remaining, 0.25) if cancel is not None else remaining)
            try:
                chunk = sock.recv(min(n - len(data), 65536))
            except socket.timeout:
                if cancel is None:
                    raise
                continue
            if not chunk:
                raise ValueError("truncated frame")
            data.extend(chunk)
        return bytes(data)
    size = struct.unpack("!I", read(4))[0]
    if not 0 < size <= limit:
        raise ValueError("invalid frame size")
    return strict_loads(read(size))


def send(sock, value, limit, deadline):
    data = encode(value)
    if not 0 < len(data) <= limit:
        raise ValueError("frame too large")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("IPC deadline")
    sock.settimeout(remaining)
    sock.sendall(struct.pack("!I", len(data)) + data)


def peer_uid(sock):
    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


def context_of(request):
    """Yanıtta birebir geri yansıtılması gereken istek bağlamı."""
    return {key: request[key] for key in ("job_id", "mode", "ip", "port", "server_name",
                                           "ssh_host_key_sha256", "policy_sha256", "allow_private")}


def check_socket_path(path, probe_uid):
    """Bağlanmadan önce socket yolunu doğrular: sembolik bağlantı yok, dizin ve socket probe'a ait,
    dizin grup/diğerleri tarafından yazılamaz. Asıl kimlik kontrolü bağlantı sonrası SO_PEERCRED'dir."""
    directory = os.path.dirname(path)
    d = os.lstat(directory)
    if not stat.S_ISDIR(d.st_mode) or d.st_uid != probe_uid or d.st_mode & 0o022:
        raise PermissionError("probe socket directory has unexpected owner or mode")
    s = os.lstat(path)
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid != probe_uid:
        raise PermissionError("probe socket has unexpected type or owner")


def request_probe(request, *, policy, address_class, path=SOCKET_PATH, timeout=WORKER_TIMEOUT_SECONDS,
                  probe_uid=PROBE_UID, cancel=None):
    """Tek bir probe isteği gönderir ve doğrulanmış report döndürür; her sapma istisnadır."""
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError("invalid probe request fields")
    deadline = time.monotonic() + timeout
    check_socket_path(path, probe_uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(min(CONNECT_TIMEOUT_SECONDS, timeout))
        sock.connect(path)
        if peer_uid(sock) != probe_uid:
            raise PermissionError("unexpected probe peer")
        send(sock, request, MAX_REQUEST, deadline)
        response = receive(sock, MAX_RESPONSE, deadline, cancel=cancel)
    return validate_response(request, response, policy=policy, address_class=address_class)


# --- Yanıt şeması -----------------------------------------------------------------------------

def _require(condition, what):
    if not condition:
        raise ProbeResponseError(what)


def _is_int(value):
    return type(value) is int


def _is_number(value):
    return type(value) in (int, float)


def _opt_str(value):
    return value is None or type(value) is str


def _command_result(value, where):
    # scanner.run() çıktısı: exit, output, elapsed_ms ve isteğe bağlı output_utf8_valid
    _require(isinstance(value, dict), where)
    keys = set(value)
    _require(keys in ({"exit", "output", "elapsed_ms"}, {"exit", "output", "elapsed_ms", "output_utf8_valid"}), where + " keys")
    _require(value["exit"] is None or _is_int(value["exit"]), where + ".exit")
    _require(type(value["output"]) is str, where + ".output")
    _require(_is_number(value["elapsed_ms"]) and value["elapsed_ms"] >= 0, where + ".elapsed_ms")
    if "output_utf8_valid" in value:
        _require(type(value["output_utf8_valid"]) is bool, where + ".output_utf8_valid")


def _tls_probe(value, group, where):
    _require(isinstance(value, dict) and set(value) == {"requested_group", "negotiated_group", "status", "established", "evidence"}, where + " keys")
    _require(value["requested_group"] == group and _opt_str(value["requested_group"]), where + ".requested_group")
    _require(_opt_str(value["negotiated_group"]), where + ".negotiated_group")
    _require(value["status"] in ("verified", "scanner_unsupported", "handshake_failed", "unknown"), where + ".status")
    _require(type(value["established"]) is bool, where + ".established")
    _command_result(value["evidence"], where + ".evidence")


def _tls_result(result, request):
    _require(set(result) == {"sni", "baseline", "groups", "verified_hybrid_groups", "verified_classical_groups", "certificate", "readiness"}, "tls result keys")
    sni = request["server_name"] or None
    _require(result["sni"] == {"sent": sni is not None, "server_name": sni}
             and type(result["sni"]["sent"]) is bool, "tls sni context")
    _tls_probe(result["baseline"], None, "baseline")
    _require(isinstance(result["groups"], list) and len(result["groups"]) == len(TLS_GROUPS), "groups length")
    for group, entry in zip(TLS_GROUPS, result["groups"]):
        _tls_probe(entry, group, f"groups[{group}]")
    verified = [e["requested_group"] for e in result["groups"] if e["status"] == "verified"]
    _require(result["verified_hybrid_groups"] == [g for g in verified if g in TLS_GROUPS[:4]], "verified_hybrid_groups")
    _require(result["verified_classical_groups"] == [g for g in verified if g in TLS_GROUPS[4:]], "verified_classical_groups")
    cert = result["certificate"]
    _require(isinstance(cert, dict) and set(cert) == {"trust_verified", "verification", "details"}, "certificate keys")
    _require(type(cert["trust_verified"]) is bool, "certificate.trust_verified")
    _command_result(cert["verification"], "certificate.verification")
    details = cert["details"]
    _require(details == {} or (isinstance(details, dict) and set(details) == {"output", "exit"}
                                and type(details["output"]) is str and (details["exit"] is None or _is_int(details["exit"]))), "certificate.details")
    readiness = result["readiness"]
    _require(isinstance(readiness, dict) and set(readiness) == {"hybrid_kex", "classical_fallback", "crypto_agility", "numeric_score"}, "readiness keys")
    _require(readiness["hybrid_kex"] == ("observed" if result["verified_hybrid_groups"] else "not_observed"), "readiness.hybrid_kex")
    _require(readiness["classical_fallback"] == ("observed" if result["verified_classical_groups"] else "unknown"), "readiness.classical_fallback")
    _require(readiness["crypto_agility"] == "not_assessed" and readiness["numeric_score"] is None, "readiness fixed fields")


def _ssh_result(result):
    _require(set(result) == {"negotiated_kex", "host_key_algorithm", "server_offered_kex", "status", "host_key_status",
                             "host_key_verified", "user_authenticated", "evidence"}, "ssh result keys")
    _require(_opt_str(result["negotiated_kex"]) and _opt_str(result["host_key_algorithm"]), "ssh algorithms")
    _require(isinstance(result["server_offered_kex"], list) and all(type(x) is str for x in result["server_offered_kex"]), "ssh server_offered_kex")
    _require(result["status"] in ("hybrid_verified", "hybrid_selected", "classical_selected", "unknown"), "ssh status")
    _require(result["host_key_status"] in ("verified", "mismatch", "unknown_host", "rejected", "not_observed"), "ssh host_key_status")
    _require(type(result["host_key_verified"]) is bool and type(result["user_authenticated"]) is bool, "ssh booleans")
    # Anahtar doğrulanmadan "verified" durumu tutarsızdır
    _require(not result["host_key_verified"] or result["host_key_status"] == "verified", "ssh host key consistency")
    _require(result["status"] != "hybrid_verified" or result["host_key_verified"], "ssh status consistency")
    _command_result(result["evidence"], "ssh evidence")


def validate_response(request, response, *, policy, address_class):
    """Probe yanıtını istek ve worker'ın kendi politika kararıyla karşılaştırır; report döndürür."""
    _require(isinstance(response, dict), "response type")
    _require(_is_int(response.get("job_id")) and response["job_id"] == request["job_id"], "job id mismatch")
    if set(response) == {"job_id", "error"}:
        code = response["error"]
        _require(type(code) is str and code in ERROR_CODES, "unknown error code")
        raise ProbeError(code)
    _require(set(response) == {"job_id", "context", "report"}, "response keys")
    _require(canonical(response["context"]) == canonical(context_of(request)), "context mismatch")
    report = response["report"]
    _require(isinstance(report, dict) and set(report) == {"version", "timestamp", "mode", "target", "port", "execution_context", "network_policy", "result"}, "report keys")
    _require(report["version"] == REPORT_VERSION, "report version")
    _require(type(report["timestamp"]) is str, "report timestamp")
    try:
        stamp = datetime.fromisoformat(report["timestamp"])
    except ValueError:
        raise ProbeResponseError("report timestamp format") from None
    _require(stamp.tzinfo is not None and stamp.utcoffset().total_seconds() == 0, "report timestamp timezone")
    _require(report["mode"] == request["mode"] and report["target"] == request["ip"] and report["execution_context"] == "managed", "report context")
    _require(type(report["port"]) is int and report["port"] == request["port"], "report port mismatch")
    np = report["network_policy"]
    _require(isinstance(np, dict) and set(np) == {"schema", "sha256", "source", "enforcement", "kernel_enforcement", "address_class", "private_approved"}, "network_policy keys")
    _require(np["schema"] == policy.schema and np["sha256"] == policy.sha256 == request["policy_sha256"], "network_policy digest")
    _require(type(np["source"]) is str and np["enforcement"] == "application" and np["kernel_enforcement"] == "not_verified", "network_policy enforcement")
    _require(np["address_class"] == address_class and type(np["private_approved"]) is bool and np["private_approved"] is request["allow_private"], "network_policy decision")
    result = report["result"]
    _require(isinstance(result, dict), "result type")
    if request["mode"] == "tls":
        _tls_result(result, request)
    else:
        _ssh_result(result)
    return report
