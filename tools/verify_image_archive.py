"""Verify a single-image docker save archive against an independently known ID."""
import hashlib
import json
import re
import tarfile
import sys

def verify(path, expected):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise ValueError("invalid expected image ID")
    with tarfile.open(path, "r:") as archive:
        members = {}
        for member in archive:
            if member.name in members:
                raise ValueError("duplicate archive member")
            members[member.name] = member
        def stream(name):
            member = members[name]
            if not member.isfile():
                raise ValueError("not a regular file")
            return archive.extractfile(member)
        def metadata(name):
            with stream(name) as f:
                data = f.read(8*1024*1024+1)
            if len(data)>8*1024*1024:
                raise ValueError("metadata too large")
            return data
        manifest, = json.loads(metadata("manifest.json"))
        config = metadata(manifest["Config"])
        if "sha256:"+hashlib.sha256(config).hexdigest() != expected:
            raise ValueError("config digest mismatch")
        root = json.loads(config)["rootfs"]
        layers = manifest["Layers"]
        if root["type"] != "layers" or len(layers) != len(root["diff_ids"]):
            raise ValueError("layer count mismatch")
        for name, digest in zip(layers, root["diff_ids"]):
            h = hashlib.sha256()
            with stream(name) as f:
                for chunk in iter(lambda:f.read(1024*1024), b""):
                    h.update(chunk)
            if "sha256:"+h.hexdigest() != digest:
                raise ValueError("layer digest mismatch")
        return expected

if __name__ == "__main__":
    print(verify(sys.argv[1], sys.argv[2]))
