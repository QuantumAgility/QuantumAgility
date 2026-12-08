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
