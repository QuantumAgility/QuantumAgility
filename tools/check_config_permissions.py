"""Ensure public, bind-mounted configuration is readable without capabilities."""
import argparse
import os
import stat
from pathlib import Path

FILES = ("Caddyfile", "deploy/redis/redis.conf")

def check(root, fix=False):
    for name in FILES:
        path = root / name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise ValueError(f"unsafe configuration: {name}")
            if fix:
                os.fchmod(fd, 0o644)
            elif stat.S_IMODE(info.st_mode) != 0o644:
                raise ValueError(f"configuration mode must be 0644: {name}")
        finally:
            os.close(fd)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args()
    check(Path(__file__).resolve().parent.parent, args.fix)
    print("public configuration permissions: ok")
