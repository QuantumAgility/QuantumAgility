import socket
import struct
import time
import unittest
from unittest.mock import patch
from netpolicy import parse_policy
from probe_ipc import receive, send
from probe_service import validate, execute

class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.policy=parse_policy({"schema":"qa-network-policy-1","protected_networks":[{"network":"172.30.0.0/16","label":"fixture"}]},sha256="a"*64)
        self.request={"job_id":1,"mode":"tls","ip":"9.9.9.9","port":443,"server_name":"fixture.example","ssh_host_key":"","ssh_host_key_sha256":"","policy_sha256":"a"*64,"allow_private":False}
    def test_tls(self):
        with patch("probe_service.tls_scan",return_value={}) as scan:
            report=execute(self.request,self.policy)
        scan.assert_called_once_with("9.9.9.9",443,server_name="fixture.example")
        self.assertEqual(report["network_policy"]["kernel_enforcement"],"not_verified")
    def test_invalid(self):
        for changes in ({"job_id":True},{"port":True},{"ip":"127.0.0.1"},{"ip":"example.com"},{"server_name":"-bad"},{"policy_sha256":"b"*64},{"mode":"host"},{"path":"/tmp/a"},{"allow_private":1},{"mode":"ssh"}):
            with self.subTest(changes=changes),self.assertRaises((ValueError,TypeError)):
                validate({**self.request,**changes},self.policy)
    def test_frame(self):
        a,b=socket.socketpair()
        with a,b:
            send(a,self.request,16384,time.monotonic()+1)
            self.assertEqual(receive(b,16384,time.monotonic()+1),self.request)
    def test_bad_frames(self):
        for data in (b'{"x":1,"x":2}',b'\xff',b'{'):
            a,b=socket.socketpair()
            with a,b:
                a.sendall(struct.pack("!I",len(data))+data)
                with self.assertRaises(ValueError): receive(b,16384,time.monotonic()+1)
    def test_size_and_timeout(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(struct.pack("!I",16385))
            with self.assertRaises(ValueError): receive(b,16384,time.monotonic()+1)
            with self.assertRaises(TimeoutError): receive(b,16384,time.monotonic()+0.01)
