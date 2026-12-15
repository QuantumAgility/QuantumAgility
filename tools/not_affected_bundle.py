"""Prepare and verify VEX payloads using public operations only."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from signed_vex_gate import verified_document
from signed_not_affected_gate import unique_object


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="command", required=True)
    for command, args in (("canonicalize", ("source", "output")),
                          ("bundle", ("payload", "signature", "output")),
                          ("verify", ("payload", "bundle", "key"))):
        parser = sub.add_parser(command)
        for arg in args:
            parser.add_argument(arg, type=Path)
    a = p.parse_args()
    if a.command == "canonicalize":
        data = json.loads(a.source.read_bytes(), object_pairs_hook=unique_object)
        payload = (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                              allow_nan=False) + "\n").encode()
        with a.output.open("xb") as f:
            f.write(payload)
        print(hashlib.sha256(payload).hexdigest())
    elif a.command == "bundle":
        digest = hashlib.sha256(a.payload.read_bytes()).digest()
        bundle = {"messageSignature": {"messageDigest": {"algorithm": "SHA2_256",
                  "digest": base64.b64encode(digest).decode()},
                  "signature": base64.b64encode(a.signature.read_bytes()).decode()}}
        with a.output.open("x") as f:
            json.dump(bundle, f)
    else:
        verified_document(a.payload, a.bundle, a.key)


if __name__ == "__main__":
    main()
