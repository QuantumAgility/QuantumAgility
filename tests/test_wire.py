import unittest
from wire_verify import Reader, hello, parse, classify

def vec(b,n): return len(b).to_bytes(n,"big")+b
def ext(t,b): return t.to_bytes(2,"big")+vec(b,2)
def server():
    return b"\x03\x03"+bytes(32)+b"\x00\x13\x01\x00"+vec(ext(43,b"\x03\x04")+ext(51,b"\x11\xec"+vec(b"abc",2)),2)
def record(b): return b"\x16\x03\x03"+vec(b,2)
class WireTests(unittest.TestCase):
    def test_group(self):
        self.assertEqual(hello(server(),True)["selected_group"],0x11ec)
    def test_fragment(self):
        b=server(); h=b"\x02"+vec(b,3)
        self.assertEqual(parse(record(h[:9])+record(h[9:]),True)["hellos"][0]["selected_version"],0x304)
    def test_truncated(self):
        with self.assertRaises(ValueError): hello(server()[:-1],True)
    def test_alert(self):
        self.assertEqual(parse(b"\x15\x03\x03\x00\x02\x02\x28",True)["alerts"],[[2,40]])
    def test_incomplete(self):
        self.assertEqual(classify({"complete":False},0x11ec,True),"INCONCLUSIVE")
