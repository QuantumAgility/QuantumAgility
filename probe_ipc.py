"""Bounded, single-request Unix socket protocol. No executable/path input."""
import json
import socket
import struct
import time
from strict_json import strict_loads

MAX_REQUEST = 16384
MAX_RESPONSE = 8 * 1024 * 1024
SOCKET_PATH = "/run/qa-probe/probe.sock"

def encode(value):
    return json.dumps(value, allow_nan=False, separators=(",", ":")).encode("utf-8")

def receive(sock, limit, deadline):
    def read(n):
        data = bytearray()
        while len(data) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("IPC deadline")
            sock.settimeout(remaining)
            chunk = sock.recv(min(n-len(data), 65536))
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
    remaining = deadline-time.monotonic()
    if remaining <= 0:
        raise TimeoutError("IPC deadline")
    sock.settimeout(remaining)
    sock.sendall(struct.pack("!I", len(data))+data)

def request_probe(request, path=SOCKET_PATH):
    deadline = time.monotonic()+160
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(path)
        # Dedicated probe UID; not the worker UID.
        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 65533:
            raise PermissionError("unexpected probe peer")
        send(sock, request, MAX_REQUEST, deadline)
        response = receive(sock, MAX_RESPONSE, deadline)
    if not isinstance(response, dict) or set(response) != {"job_id", "report"} or type(response["job_id"]) is not int or response["job_id"] != request["job_id"]:
        raise ValueError("invalid probe response")
    report = response["report"]
    if not isinstance(report, dict) or set(report) != {"version","timestamp","mode","target","execution_context","network_policy","result"}:
        raise ValueError("invalid report shape")
    policy = report["network_policy"]
    if (report["mode"] != request["mode"] or report["target"] != request["ip"]
        or report["execution_context"] != "managed" or not isinstance(report["result"],dict)
        or not isinstance(policy,dict) or policy.get("sha256") != request["policy_sha256"]
        or policy.get("kernel_enforcement") != "not_verified"):
        raise ValueError("report context mismatch")
    return report
