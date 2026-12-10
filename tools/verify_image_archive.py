"""Verify a single-image docker save archive against an independently known ID."""
import hashlib
import gzip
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
        config_id = "sha256:"+hashlib.sha256(config).hexdigest()
        if config_id != expected:
            # Bind the independently supplied OCI manifest digest to this exact config.
            name = "blobs/sha256/" + expected.split(":")[1]
            if name not in members:
                raise ValueError("config digest mismatch")
            raw = metadata(name)
            if "sha256:"+hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("OCI manifest digest mismatch")
            oci = json.loads(raw)
            descriptor = oci["config"]
            if oci.get("schemaVersion") != 2 or descriptor["digest"] != config_id or descriptor["size"] != len(config):
                raise ValueError("OCI config mismatch")
            if len(oci["layers"]) != len(manifest["Layers"]):
                raise ValueError("OCI layer count mismatch")
            for desc, layer_name in zip(oci["layers"], manifest["Layers"]):
                if desc["digest"] != "sha256:"+layer_name.rsplit("/",1)[-1]:
                    raise ValueError("OCI layer binding mismatch")
                h = hashlib.sha256()
                size = 0
                with stream(layer_name) as f:
                    for chunk in iter(lambda:f.read(1024*1024), b""):
                        h.update(chunk)
                        size += len(chunk)
                if "sha256:"+h.hexdigest() != desc["digest"] or size != desc["size"]:
                    raise ValueError("OCI layer digest mismatch")
        root = json.loads(config)["rootfs"]
        layers = manifest["Layers"]
        if root["type"] != "layers" or len(layers) != len(root["diff_ids"]):
            raise ValueError("layer count mismatch")
        for name, digest in zip(layers, root["diff_ids"]):
            h = hashlib.sha256()
            with stream(name) as f:
                compressed = f.read(2) == b"\x1f\x8b"
                f.seek(0)
                reader = gzip.GzipFile(fileobj=f) if compressed else f
                for chunk in iter(lambda:reader.read(1024*1024), b""):
                    h.update(chunk)
            if "sha256:"+h.hexdigest() != digest:
                raise ValueError("layer digest mismatch")
        return config_id

if __name__ == "__main__":
    print(verify(sys.argv[1], sys.argv[2]))
