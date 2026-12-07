"""VM-only real kernel release crash regression."""
import os, sys, subprocess, json
import qa_fwlab_kernel as k

assert os.uname().nodename == "qa-fwlab-01"
ip, port = "44.31.0.10", 443
for stage in ("before_cleanup", "between_layers", "before_ack"):
    k.clear_approvals()
    k.approve(ip, port, "LAB-RELEASE")
    g = k.worker_grant(ip, port)
    assert g["status"] == "granted", g
    pid = k.probe_pid()
    k.units("stop")
    try:
        code = f"import sys;sys.path.insert(0,'{k.LAB}/src');import egress_client as e;e._write_request(e.REQUEST_DIR,{g['job_id']},'release',{ip!r},{port},{g['nonce']!r},e.time.time())"
        k.sh(["setpriv","--reuid=65531","--regid=65531","--clear-groups","python3","-I","-c",code])
        child = """
import sys, os, signal
sys.path.insert(0, sys.argv[1])
import qa_egress_helper as q
h=q.Helper()
stage=sys.argv[2]
def kill(): os.kill(os.getpid(),signal.SIGKILL)
remove=h.remove_elements
ack=h.ack
run=h.run
def wrapped(*a,**kw):
    if stage=='before_cleanup': kill()
    return remove(*a,**kw)
def runner(args,*a,**kw):
    if stage=='between_layers' and args[0]=='nsenter' and 'conntrack' in args and '-D' in args: kill()
    return run(args,*a,**kw)
def acknowledge(job,kind,*a,**kw):
    if stage=='before_ack' and kind=='release': kill()
    return ack(job,kind,*a,**kw)
h.remove_elements=wrapped
h.run=runner
h.ack=acknowledge
h.sync()
"""
        p=subprocess.run(["python3","-I","-c",child,k.LIB,stage],capture_output=True,text=True)
        before={ "host":k.elements(k.HOST_TABLE), "netns":k.elements(k.NETNS_TABLE,pid)}
        recovery=k.sync()
        after={"host":k.elements(k.HOST_TABLE),"netns":k.elements(k.NETNS_TABLE,pid)}
        ack=k.wait_ack(g["job_id"],kind="release",timeout=1)
        ok=p.returncode==-9 and recovery["rc"]==0 and after=={"host":[],"netns":[]} and (not ack or ack["status"]!="released")
        k.record("R-"+stage,"Real release SIGKILL","No restored grant or false success",{"rc":p.returncode,"stderr":p.stderr[-300:],"before":before,"after":after,"ack":ack,"recovery":recovery},ok)
    finally:
        k.units("start")
        k.clear_approvals()
sys.exit(any(r["result"]!="PASS" for r in k.RESULTS))
