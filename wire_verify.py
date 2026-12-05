"""Bounded TLS Hello parser and loopback-only wire capture proxy."""
import socket, threading, select, hashlib, base64
HRR=bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
GROUPS={0x001d:"X25519",0x11ec:"X25519MLKEM768"}
LIMIT=262144
class Reader:
    def __init__(self,b): self.b=b; self.i=0
    def take(self,n):
        if n<0 or self.i+n>len(self.b): raise ValueError("truncated")
        v=self.b[self.i:self.i+n]; self.i+=n; return v
    def num(self,n): return int.from_bytes(self.take(n),"big")
    def vec(self,n): return self.take(self.num(n))
    def remaining(self): return len(self.b)-self.i

def hello(body,server):
    r=Reader(body); r.take(2); random=r.take(32); r.vec(1)
    if server: r.take(3)
    else: r.vec(2); r.vec(1)
    ext=Reader(r.vec(2)); result={"hrr":server and random==HRR}
    if r.remaining(): raise ValueError("trailing hello")
    seen=set()
    while ext.remaining():
        t=ext.num(2); x=Reader(ext.vec(2))
        if t in seen: raise ValueError("duplicate extension")
        seen.add(t)
        if t==10 and not server:
            g=Reader(x.vec(2)); result["supported_groups"]=[]
            while g.remaining(): result["supported_groups"].append(g.num(2))
        elif t==51:
            if server:
                result["selected_group"]=x.num(2)
                if not result["hrr"]: x.vec(2)
            else:
                g=Reader(x.vec(2)); result["key_shares"]=[]
                while g.remaining(): result["key_shares"].append(g.num(2)); g.vec(2)
        elif t==43 and server: result["selected_version"]=x.num(2)
        else: continue
        if x.remaining(): raise ValueError("trailing extension")
    return result

def parse(data,server):
    r=Reader(data); pending=b""; out=[]; alerts=[]
    while r.remaining()>=5:
        kind=r.num(1); r.take(2); n=r.num(2)
        if n>r.remaining(): break
        body=r.take(n)
        if kind==21 and len(body)==2: alerts.append(list(body))
        if kind!=22: continue
        pending+=body
        while len(pending)>=4:
            size=int.from_bytes(pending[1:4],"big")
            if size>LIMIT: raise ValueError("oversize handshake")
            if len(pending)<4+size: break
            typ=pending[0]
            if typ==(2 if server else 1): out.append(hello(pending[4:4+size],server))
            pending=pending[4+size:]
    return {"hellos":out,"alerts":alerts}

class Capture:
    def __init__(self,target):
        self.target=target; self.buffers=[bytearray(),bytearray()]; self.error=None
        self.listener=socket.socket(); self.listener.bind(("127.0.0.1",0)); self.listener.listen(1); self.listener.settimeout(8)
        self.port=self.listener.getsockname()[1]; self.thread=threading.Thread(target=self.run,daemon=True)
    def run(self):
        try:
            with self.listener, self.listener.accept()[0] as client, socket.create_connection(("127.0.0.1",self.target),timeout=8) as server:
                peers=[client,server]
                while True:
                    ready,_,_=select.select(peers,[],[],8)
                    if not ready: break
                    for s in ready:
                        data=s.recv(16384); i=peers.index(s)
                        if not data: return
                        if len(self.buffers[i])+len(data)>LIMIT: raise ValueError("capture limit")
                        self.buffers[i].extend(data); peers[1-i].sendall(data)
        except Exception as e: self.error=type(e).__name__
    def __enter__(self): self.thread.start(); return self
    def __exit__(self,*args): self.thread.join(10); self.listener.close()
    def evidence(self):
        result={"capture_error":self.error,"complete":not self.thread.is_alive() and self.error is None}
        for i,name in enumerate(("client","server")):
            data=bytes(self.buffers[i]); result[name]={"sha256":hashlib.sha256(data).hexdigest(),"base64":base64.b64encode(data).decode(),**parse(data,i==1)}
        return result

def classify(e,group,expected):
    if not e["complete"]: return "INCONCLUSIVE"
    clients=e["client"]["hellos"]; servers=e["server"]["hellos"]
    if not clients or not any(group in h.get("supported_groups",[]) and group in h.get("key_shares",[]) for h in clients): return "INCONCLUSIVE"
    final=[h for h in servers if not h["hrr"]]
    if final:
        h=final[-1]
        return "PASS" if expected and h.get("selected_group")==group and h.get("selected_version")==0x0304 else "FAIL"
    if [2,40] in e["server"]["alerts"]: return "FAIL" if expected else "PASS"
    return "INCONCLUSIVE"
