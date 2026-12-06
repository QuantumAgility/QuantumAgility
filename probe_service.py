"""Credential-free probe; deployment activation is deliberately deferred."""
import os
import re
import socket
import struct
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from netpolicy import load_policy, check_target, policy_record
from sni import normalize_server_name
from sshkeys import canonical_host_key, known_hosts_file
from scanner import VERSION, tls_scan, ssh_scan
from probe_ipc import receive, send, MAX_REQUEST, MAX_RESPONSE, SOCKET_PATH

FIELDS = {"job_id","mode","ip","port","server_name","ssh_host_key","ssh_host_key_sha256","policy_sha256","allow_private"}
POLICY_PATH = "/etc/qa/network-policy.json"

def validate(request, policy):
    if not isinstance(request,dict) or set(request)!=FIELDS:
        raise ValueError("invalid request fields")
    if type(request["job_id"]) is not int or not 1 <= request["job_id"] <= 2**63-1:
        raise ValueError("invalid job id")
    if request["mode"] not in ("tls","ssh"):
        raise ValueError("invalid mode")
    for key in ("ip","server_name","ssh_host_key","ssh_host_key_sha256","policy_sha256"):
        if type(request[key]) is not str:
            raise ValueError("invalid field type")
    if not re.fullmatch("[0-9a-f]{64}",request["policy_sha256"]) or request["policy_sha256"] != policy.sha256:
        raise ValueError("policy digest mismatch")
    decision=check_target(request["ip"],request["port"],policy,allow_private=request["allow_private"])
    if (normalize_server_name(request["server_name"]) or "") != request["server_name"]:
        raise ValueError("noncanonical SNI")
    key=None
    if request["mode"]=="ssh":
        if request["server_name"]:
            raise ValueError("SSH SNI not supported")
        key=canonical_host_key(request["ssh_host_key"])
        if key.openssh != request["ssh_host_key"] or key.fingerprint != request["ssh_host_key_sha256"]:
            raise ValueError("noncanonical SSH key")
    elif request["ssh_host_key"] or request["ssh_host_key_sha256"]:
        raise ValueError("unexpected SSH key")
    return decision,key

def execute(request,policy):
    decision,key=validate(request,policy)
    ip,port=request["ip"],request["port"]
    with known_hosts_file(ip,port,key) if key else nullcontext() as path:
        result=ssh_scan(ip,port,path) if key else tls_scan(ip,port,server_name=request["server_name"])
    return {"version":VERSION,"timestamp":datetime.now(timezone.utc).isoformat(),
            "mode":request["mode"],"target":ip,"execution_context":"managed",
            "network_policy":{**policy_record(policy),"address_class":decision.category,
                              "private_approved":request["allow_private"]},"result":result}

def serve():
    # Socket directory provisioned externally, owned by probe, group worker.
    os.umask(0o007)
    seen=set()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(SOCKET_PATH)
        os.chmod(SOCKET_PATH,0o660)
        server.listen(1)
        while True:
            conn,_=server.accept()
            with conn:
                try:
                    _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=65534:
                        raise PermissionError("unauthorized peer")
                    request=receive(conn,MAX_REQUEST,time.monotonic()+5)
                    policy=load_policy(POLICY_PATH)
                    validate(request,policy)
                    job_id=request["job_id"]
                    if job_id in seen or len(seen)>=100000:
                        raise ValueError("duplicate job or replay capacity exhausted")
                    seen.add(job_id)
                    report=execute(request,policy)
                    send(conn,{"job_id":job_id,"report":report},MAX_RESPONSE,time.monotonic()+5)
                except Exception:
                    # No untrusted diagnostics or credentials in logs.
                    continue

if __name__=="__main__":
    serve()
