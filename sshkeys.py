"""SSH host key doğrulama, kanonik serileştirme ve geçici known_hosts üretimi.

Kullanıcıdan gelen anahtar metni hiçbir zaman olduğu gibi known_hosts dosyasına yazılmaz.
Anahtar cryptography ile ayrıştırılır, izin verilen tiplerle sınırlandırılır ve
OpenSSH formatında yeniden serileştirilir; known_hosts satırının host kısmı yalnızca
pinlenmiş IP ve doğrulanmış porttan üretilir.
"""
import base64
import hashlib
import ipaddress
import os
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_public_key

__all__ = ["HostKeyError", "CanonicalHostKey", "canonical_host_key", "known_hosts_line", "known_hosts_file",
           "ALLOWED_ALGORITHMS", "MAX_INPUT", "MIN_RSA_BITS", "MAX_RSA_BITS"]

# İzin verilen host key tipleri ve beklenen cryptography sınıfı / eğri
ALLOWED_ALGORITHMS = {
    "ssh-ed25519": (ed25519.Ed25519PublicKey, None),
    "ssh-rsa": (rsa.RSAPublicKey, None),
    "ecdsa-sha2-nistp256": (ec.EllipticCurvePublicKey, ec.SECP256R1),
    "ecdsa-sha2-nistp384": (ec.EllipticCurvePublicKey, ec.SECP384R1),
    "ecdsa-sha2-nistp521": (ec.EllipticCurvePublicKey, ec.SECP521R1),
}
# Açıkça reddedilen, bilinen ama izin verilmeyen tipler (daha anlaşılır hata mesajı için)
REJECTED_ALGORITHMS = {
    "ssh-dss": "DSA host keys are not accepted",
}
# Asset.ssh_host_key alanı 8192 karakterle sınırlı; 16384 bitlik RSA anahtarı ~2.8 KB tutar
MAX_INPUT = 8192
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 16384


class HostKeyError(ValueError):
    """Geçersiz veya izin verilmeyen SSH host key."""


@dataclass(frozen=True)
class CanonicalHostKey:
    algorithm: str
    openssh: str          # "<algoritma> <base64>" — yorum alanı olmadan
    fingerprint: str      # OpenSSH biçiminde "SHA256:<base64, dolgusuz>"
    bits: int


def _read_string(blob, offset):
    if offset + 4 > len(blob):
        raise HostKeyError("truncated SSH key blob")
    size = int.from_bytes(blob[offset:offset + 4], "big")
    end = offset + 4 + size
    if end > len(blob):
        raise HostKeyError("truncated SSH key blob")
    return blob[offset + 4:end], end


def canonical_host_key(value):
    """Tek bir OpenSSH public host key'i doğrular ve kanonik biçimini döndürür."""
    if not isinstance(value, str):
        raise HostKeyError("host key must be a string")
    if len(value) > MAX_INPUT:
        raise HostKeyError(f"host key input exceeds {MAX_INPUT} characters")
    if not value.isascii():
        raise HostKeyError("host key must be ASCII")
    # Kontrol karakterleri (CR, LF, NUL, TAB vb.) known_hosts satır enjeksiyonuna izin verir
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise HostKeyError("host key must not contain control characters (newline, carriage return, NUL)")
    text = value.strip(" ")
    if not text:
        raise HostKeyError("host key is required")
    if "PRIVATE KEY" in text or text.startswith("-----"):
        raise HostKeyError("private keys and PEM blocks are not accepted; supply the public host key")
    if text.startswith("@"):
        raise HostKeyError("known_hosts markers such as @cert-authority or @revoked are not accepted")
    parts = text.split(" ")
    if "" in parts:
        raise HostKeyError("host key fields must be separated by a single space")
    # Biçim: "<algoritma> <base64>" ve isteğe bağlı tek kelimelik yorum; yorum atılır
    if len(parts) not in (2, 3):
        raise HostKeyError("supply exactly one public host key: '<algorithm> <base64> [comment]'")
    algorithm, encoded = parts[0], parts[1]
    if algorithm in REJECTED_ALGORITHMS:
        raise HostKeyError(REJECTED_ALGORITHMS[algorithm])
    if "-cert-" in algorithm:
        raise HostKeyError("SSH certificates are not supported; pin the host public key")
    if algorithm not in ALLOWED_ALGORITHMS:
        raise HostKeyError("unsupported host key algorithm")
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise HostKeyError("host key is not valid base64") from exc
    # Blob içindeki tip adı, metindeki algoritma adıyla birebir aynı olmalı
    inner, _ = _read_string(blob, 0)
    if inner != algorithm.encode("ascii"):
        raise HostKeyError("algorithm name does not match the key blob")
    try:
        key = load_ssh_public_key(f"{algorithm} {encoded}".encode("ascii"))
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise HostKeyError("host key could not be parsed") from exc
    expected_class, curve = ALLOWED_ALGORITHMS[algorithm]
    if not isinstance(key, expected_class):
        raise HostKeyError("host key type does not match algorithm")
    if curve is not None and not isinstance(key.curve, curve):
        raise HostKeyError("ECDSA curve does not match algorithm")
    bits = 256 if isinstance(key, ed25519.Ed25519PublicKey) else key.key_size if isinstance(key, rsa.RSAPublicKey) else key.curve.key_size
    if isinstance(key, rsa.RSAPublicKey) and not MIN_RSA_BITS <= bits <= MAX_RSA_BITS:
        raise HostKeyError(f"RSA host keys must be {MIN_RSA_BITS}-{MAX_RSA_BITS} bits")
    canonical = key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
    canonical_alg, canonical_b64 = canonical.split(" ")
    if canonical_alg != algorithm:
        raise HostKeyError("canonical algorithm mismatch")
    canonical_blob = base64.b64decode(canonical_b64)
    # Kanonik blob ile girdi blob'u farklıysa (ör. sonda fazladan bayt) girdi reddedilir
    if canonical_blob != blob:
        raise HostKeyError("host key blob is not in canonical form")
    digest = base64.b64encode(hashlib.sha256(canonical_blob).digest()).decode("ascii").rstrip("=")
    return CanonicalHostKey(algorithm=algorithm, openssh=canonical, fingerprint=f"SHA256:{digest}", bits=bits)


def known_hosts_line(ip, port, host_key):
    """known_hosts satırını yalnızca pinlenmiş IPv4 adresi, port ve kanonik anahtardan üretir."""
    address = ipaddress.IPv4Address(ip)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise HostKeyError("invalid SSH port")
    if not isinstance(host_key, CanonicalHostKey):
        raise TypeError("host_key must be a CanonicalHostKey")
    host = str(address) if port == 22 else f"[{address}]:{port}"
    return f"{host} {host_key.openssh}\n"


@contextmanager
def known_hosts_file(ip, port, host_key):
    """Job'a özel geçici known_hosts dosyası (dizin 0700, dosya 0600); her durumda silinir."""
    line = known_hosts_line(ip, port, host_key)
    directory = tempfile.mkdtemp(prefix="qa-known-hosts-")
    try:
        os.chmod(directory, 0o700)
        path = os.path.join(directory, "known_hosts")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(line)
        yield path
    finally:
        shutil.rmtree(directory, ignore_errors=True)
