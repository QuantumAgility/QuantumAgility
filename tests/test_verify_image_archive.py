import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from tools.verify_image_archive import verify

class ArchiveTests(unittest.TestCase):
    def test_integrity(self):
        layer=b"fixture layer"
        digest=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()
        config=json.dumps({"rootfs":{"type":"layers","diff_ids":[digest(layer)]}}).encode()
        manifest=json.dumps([{"Config":"config.json","Layers":["layer.tar"]}]).encode()
        entries=[("manifest.json",manifest),("config.json",config),("layer.tar",layer)]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"image.tar"
            def write(rows):
                with tarfile.open(path,"w") as t:
                    for name,data in rows:
                        info=tarfile.TarInfo(name); info.size=len(data)
                        t.addfile(info,io.BytesIO(data))
            write(entries)
            self.assertEqual(verify(path,digest(config)),digest(config))
            with self.assertRaises(ValueError):
                verify(path,digest(b"wrong"))
            for rows in (entries[:2]+[("layer.tar",layer+b"x")],
                         [entries[0],("config.json",config+b" "),entries[2]],
                         entries+[entries[2]],
                         [("manifest.json",b'[{"Config":"config.json","Layers":[]}]')]+entries[1:]):
                write(rows)
                with self.assertRaises(ValueError):
                    verify(path,digest(config))

    def test_oci_identity_and_tampering(self):
        import gzip
        digest=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()
        layer=b"synthetic layer"
        packed=gzip.compress(layer)
        config=json.dumps({"rootfs":{"type":"layers","diff_ids":[digest(layer)]}}).encode()
        name="blobs/sha256/"+digest(packed).split(":")[1]
        manifest=json.dumps([{"Config":"config.json","Layers":[name]}]).encode()
        oci={"schemaVersion":2,"config":{"digest":digest(config),"size":len(config)},
             "layers":[{"digest":digest(packed),"size":len(packed)}]}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"image.tar"
            def write(doc, data=packed, cfg=config, corrupt=False):
                raw=json.dumps(doc).encode()
                identity=digest(raw)
                rows=[("manifest.json",manifest),("config.json",cfg),(name,data),
                      ("blobs/sha256/"+identity.split(":")[1],raw+(b" " if corrupt else b""))]
                with tarfile.open(path,"w") as t:
                    for n,b in rows:
                        info=tarfile.TarInfo(n); info.size=len(b)
                        t.addfile(info,io.BytesIO(b))
                return identity
            self.assertEqual(verify(path,write(oci)),digest(config))
            for kw in ({"corrupt":True},{"data":packed+b"x"},{"cfg":config+b" "}):
                with self.subTest(kw=kw), self.assertRaises(ValueError):
                    verify(path,write(oci,**kw))
            for bad in (dict(oci,layers=[]),dict(oci,config={"digest":digest(config),"size":0}),
                        dict(oci,layers=[{"digest":digest(packed),"size":0}])):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    verify(path,write(bad))
