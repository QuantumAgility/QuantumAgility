"""Real loopback TLS transport, no external recipients or network services."""
import http.server
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.monitor_relay import deliver

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cert=Path(self.tmp.name)/"cert.pem"
        key=Path(self.tmp.name)/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
            "-keyout",str(key),"-out",str(self.cert)],check=True,capture_output=True)
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.cert,key)
        self.batch={"next_cursor":1,"alerts":[{"id":1,"events":[{"kind":"baseline"}]}]}

    def test_https(self):
        received=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()
            def log_message(self,*args): pass
        with http.server.HTTPServer(("127.0.0.1",0),Handler) as server:
            server.socket=self.context.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                with patch.dict(os.environ,{"SSL_CERT_FILE":str(self.cert),"QA_ALERT_WEBHOOK":f"https://localhost:{server.server_port}/alerts","NO_PROXY":"localhost"}):
                    deliver(self.batch,"webhook")
                self.assertEqual(received,[self.batch])
            finally:
                server.shutdown()
                thread.join(5)

    def test_smtp(self):
        received=[]
        errors=[]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            listener.settimeout(10)
            def serve():
                try:
                    conn,_=listener.accept()
                    with self.context.wrap_socket(conn,server_side=True) as tls:
                        tls.settimeout(10)
                        with tls.makefile("rwb") as f:
                            def reply(line):
                                f.write(line+b"\r\n"); f.flush()
                            reply(b"220 localhost fixture")
                            while True:
                                line=f.readline()
                                if not line: break
                                cmd=line.split()[0].upper()
                                if cmd==b"DATA":
                                    reply(b"354 send data")
                                    data=[]
                                    while True:
                                        row=f.readline()
                                        if not row: raise EOFError()
                                        if row==b".\r\n": break
                                        data.append(row)
                                    received.append(b"".join(data))
                                    reply(b"250 accepted")
                                elif cmd==b"QUIT":
                                    reply(b"221 bye"); break
                                else: reply(b"250 OK")
                except Exception as exc: errors.append(exc)
            thread=threading.Thread(target=serve,daemon=True)
            thread.start()
            with patch.dict(os.environ,{"SSL_CERT_FILE":str(self.cert),"QA_ALERT_SMTP_HOST":"localhost","QA_ALERT_SMTP_PORT":str(listener.getsockname()[1]),"QA_ALERT_FROM":"a@example.invalid","QA_ALERT_TO":"b@example.invalid","QA_ALERT_SMTP_USER":""}):
                deliver(self.batch,"email")
            thread.join(12)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors)
            self.assertEqual(len(received),1)
            from email import policy
            from email.parser import BytesParser
            self.assertEqual(json.loads(BytesParser(policy=policy.default).parsebytes(received[0]).get_content()),self.batch)
