"""Worker tarafı: job bazlı kernel egress izni isteği (root helper'a dosya spool'u üzerinden).

Akış: worker kendi spool dizinine (yalnızca kendisi yazar) bir istek bırakır; root helper bunu
operatör onayı ve host durumuyla doğrular, kernel'e süreli element ekler ve root'a ait ack
dizinine (worker'da read-only) sonucu yazar. Worker ack olmadan probe'a istek göndermez.
Ack yalnızca bilgilendiricidir: worker ack'i atlasa bile kernel allow-list'i olmayan hedefe
bağlantı kurulamaz. Worker'ın isteği tek başına kernel izni oluşturmaz.
"""
import json
import os
import secrets
import stat
import time

from strict_json import strict_loads

REQUEST_DIR = "/var/lib/quantumagility/egress/requests"
ACK_DIR = "/var/lib/quantumagility/egress/acks"
REQUEST_SCHEMA = "qa-egress-request-1"
ACK_SCHEMA = "qa-egress-ack-1"
ACK_WAIT_SECONDS = 15
MAX_ACK_BYTES = 1024


class EgressDenied(PermissionError):
    def __init__(self, code):
        super().__init__(f"egress not authorized: {code}")
        self.code = code


def _write_request(directory, job_id, kind, ip, port, nonce, now):
    doc = {"schema": REQUEST_SCHEMA, "kind": kind, "job_id": job_id, "ip": ip, "port": port,
           "requested_at": int(now), "nonce": nonce}
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise PermissionError("egress request directory must be 0700 and owned by the worker")
        tmp = f".{job_id}-{kind}.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            os.write(fd, json.dumps(doc, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, f"{job_id}-{kind}.json", src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def _read_ack(directory, job_id, kind, root_uid=0):
    try:
        fd = os.open(os.path.join(directory, f"{job_id}-{kind}.json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != root_uid or st.st_mode & 0o022 or st.st_size > MAX_ACK_BYTES:
            raise EgressDenied("untrusted_ack")
        data = os.read(fd, MAX_ACK_BYTES + 1)
    finally:
        os.close(fd)
    try:
        return strict_loads(data)
    except ValueError:
        raise EgressDenied("malformed_ack") from None


def _wait(directory, job_id, kind, nonce, timeout, root_uid, sleep=time.sleep, clock=time.monotonic):
    deadline = clock() + timeout
    while clock() < deadline:
        ack = _read_ack(directory, job_id, kind, root_uid)
        if ack is not None:
            fields = {"schema", "job_id", "kind", "nonce", "status", "code", "ip", "port", "expires_at"}
            if not isinstance(ack, dict) or set(ack) != fields or ack["schema"] != ACK_SCHEMA \
                    or ack["job_id"] != job_id or ack["kind"] != kind:
                raise EgressDenied("malformed_ack")
            # Önceki bir isteğe ait (eski) ack yok sayılır; yalnızca bu isteğin nonce'u kabul edilir
            if ack["nonce"] == nonce:
                return ack
        sleep(0.2)
    raise EgressDenied("ack_timeout")


def request_grant(job_id, ip, port, *, request_dir=REQUEST_DIR, ack_dir=ACK_DIR, timeout=ACK_WAIT_SECONDS,
                  root_uid=0, now=time.time, sleep=time.sleep, clock=time.monotonic):
    """Kernel izni ister; verilirse (nonce, expires_at) döndürür, aksi halde EgressDenied."""
    nonce = secrets.token_hex(16)
    _write_request(request_dir, job_id, "grant", ip, port, nonce, now())
    ack = _wait(ack_dir, job_id, "grant", nonce, timeout, root_uid, sleep, clock)
    if ack["status"] != "granted":
        raise EgressDenied(ack["code"] if type(ack["code"]) is str and ack["code"] else "denied")
    if ack["ip"] != ip or ack["port"] != port or type(ack["expires_at"]) is not int or ack["expires_at"] <= now():
        raise EgressDenied("ack_mismatch")
    return nonce, ack["expires_at"]


def release_grant(job_id, ip, port, nonce, *, request_dir=REQUEST_DIR, ack_dir=ACK_DIR,
                  timeout=ACK_WAIT_SECONDS, root_uid=0, now=time.time):
    """Require a trusted acknowledgement of verified kernel cleanup."""
    _write_request(request_dir, job_id, "release", ip, port, nonce, now())
    ack = _wait(ack_dir, job_id, "release", nonce, timeout, root_uid)
    if ack["status"] != "released" or ack["ip"] != ip or ack["port"] != port:
        raise EgressDenied("cleanup_unverified")
