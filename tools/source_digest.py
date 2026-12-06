"""Bir kaynak ağacının deterministik SHA-256 özeti.

Her dosya için (göreli yol, çalıştırılabilirlik biti, içerik SHA-256) sıralı olarak özetlenir.
Docker build içinde build context'e (/src), release script'inde ise `git archive` çıktısına
uygulanır; iki değerin eşit olması image'ın tam olarak o commit'in izlenen dosyalarından
üretildiğini gösterir.

Kullanım: python3 tools/source_digest.py <dizin>
"""
import hashlib
import os
import stat
import sys


def tree_digest(root):
    root = os.path.abspath(root)
    entries = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if stat.S_ISLNK(mode):
                content = os.readlink(path).encode("utf-8")
                kind = "l"
            elif stat.S_ISREG(mode):
                with open(path, "rb") as handle:
                    content = handle.read()
                kind = "x" if mode & 0o111 else "f"
            else:
                continue
            entries.append(f"{kind} {hashlib.sha256(content).hexdigest()} {rel}\n")
    entries.sort()
    return hashlib.sha256("".join(entries).encode("utf-8")).hexdigest(), len(entries)


def main():
    digest, count = tree_digest(sys.argv[1])
    print(f"{digest} {count}")


if __name__ == "__main__":
    main()
