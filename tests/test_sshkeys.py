"""SSH host key kanonikleştirme ve known_hosts üretimi testleri."""
import base64
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from sshkeys import (MAX_INPUT, CanonicalHostKey, HostKeyError, canonical_host_key, known_hosts_file,
                     known_hosts_line)


def openssh(public_key):
    return public_key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


def ssh_string(data):
    return len(data).to_bytes(4, "big") + data


class CanonicalHostKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ed = openssh(ed25519.Ed25519PrivateKey.generate().public_key())
        cls.rsa2048 = openssh(rsa.generate_private_key(65537, 2048).public_key())
        cls.rsa1024 = openssh(rsa.generate_private_key(65537, 1024).public_key())
        cls.ecdsa = {curve.name: openssh(ec.generate_private_key(curve()).public_key()) for curve in (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)}

    # --- geçerli anahtarlar -----------------------------------------------------
    def test_valid_keys(self):
        cases = [(self.ed, "ssh-ed25519", 256), (self.rsa2048, "ssh-rsa", 2048)]
        cases += [(key, f"ecdsa-sha2-nistp{name[4:7]}", int(name[4:7])) for name, key in self.ecdsa.items()]
        for text, algorithm, bits in cases:
            with self.subTest(algorithm=algorithm):
                key = canonical_host_key(text)
                self.assertEqual((key.algorithm, key.bits, key.openssh), (algorithm, bits, text))
                self.assertRegex(key.fingerprint, r"^SHA256:[A-Za-z0-9+/]{43}$")

    def test_comment_and_outer_spaces_dropped(self):
        self.assertEqual(canonical_host_key(f"  {self.ed} root@host  ").openssh, self.ed)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen gerekli")
    def test_fingerprint_matches_ssh_keygen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "k.pub"
            path.write_text(self.ed + "\n")
            out = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", str(path)], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.split()[1], canonical_host_key(self.ed).fingerprint)

    # --- reddedilen girdiler ------------------------------------------------------
    def assertRejected(self, value, pattern=None):
        with self.assertRaises(HostKeyError) as ctx:
            canonical_host_key(value)
        if pattern:
            self.assertRegex(str(ctx.exception), pattern)

    def test_rsa_minimum_size(self):
        self.assertRejected(self.rsa1024, "2048")

    def test_dsa_rejected(self):
        # Sentetik ssh-dss blob'u (p, q, g, y); cryptography DSA desteğini kaldırsa da test çalışır
        blob = ssh_string(b"ssh-dss") + b"".join(ssh_string(b"\x00" + bytes([i]) * 20) for i in range(1, 5))
        self.assertRejected("ssh-dss " + base64.b64encode(blob).decode(), "DSA")

    def test_unknown_and_certificate_algorithms(self):
        blob = self.ed.split()[1]
        self.assertRejected(f"ssh-ed448 {blob}", "unsupported")
        self.assertRejected(f"sk-ssh-ed25519@openssh.com {blob}", "unsupported")
        self.assertRejected(f"ssh-ed25519-cert-v01@openssh.com {blob}", "certificates")

    def test_invalid_or_missing_base64(self):
        self.assertRejected("ssh-ed25519", "exactly one")
        self.assertRejected("ssh-ed25519 ", "exactly one")
        self.assertRejected("ssh-ed25519 !!!notbase64!!!", "base64")
        self.assertRejected("ssh-ed25519 " + self.ed.split()[1][:-4], "base64|truncated|parsed")
        self.assertRejected("ssh-ed25519 " + base64.b64encode(b"\x00\x00").decode(), "truncated")

    def test_algorithm_blob_mismatch(self):
        self.assertRejected("ssh-rsa " + self.ed.split()[1], "does not match")
        self.assertRejected("ecdsa-sha2-nistp384 " + self.ecdsa["secp256r1"].split()[1], "does not match")
        # Blob içindeki ad eşleşse bile eğri farklıysa reddedilir
        raw = base64.b64decode(self.ecdsa["secp256r1"].split()[1])
        _, rest = raw[4:4 + 19], raw[4 + 19:]
        forged = ssh_string(b"ecdsa-sha2-nistp384") + rest
        self.assertRejected("ecdsa-sha2-nistp384 " + base64.b64encode(forged).decode())

    def test_trailing_bytes_not_canonical(self):
        blob = base64.b64decode(self.ed.split()[1]) + b"\x00\x00\x00\x00"
        self.assertRejected("ssh-ed25519 " + base64.b64encode(blob).decode())

    def test_newline_and_carriage_return_injection(self):
        for value in (self.ed + "\n@cert-authority * " + self.ed, self.ed + "\r\n[evil]:22 " + self.ed,
                      self.ed + "\n", "\n" + self.ed, self.ed.replace(" ", "\t")):
            with self.subTest(value=repr(value)[:40]):
                self.assertRejected(value, "control characters")

    def test_nul_byte(self):
        self.assertRejected(self.ed + "\x00", "control characters")
        self.assertRejected(self.ed[:20] + "\x00" + self.ed[20:], "control characters")

    def test_known_hosts_markers(self):
        for marker in ("@cert-authority", "@revoked"):
            with self.subTest(marker=marker):
                self.assertRejected(f"{marker} {self.ed}", "markers")

    def test_multiple_keys(self):
        self.assertRejected(f"{self.ed} {self.rsa2048}", "exactly one")
        self.assertRejected(f"{self.ed},{self.rsa2048}")

    def test_private_key_input(self):
        private = ed25519.Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()).decode()
        self.assertRejected(private)
        self.assertRejected(private.replace("\n", " ").strip(), "private")
        self.assertRejected("-----BEGIN PUBLIC KEY----- abc -----END PUBLIC KEY-----", "PEM")

    def test_oversized_input(self):
        self.assertRejected("ssh-ed25519 " + "A" * MAX_INPUT, f"{MAX_INPUT}")

    def test_non_string_and_non_ascii(self):
        self.assertRejected(self.ed.encode())
        self.assertRejected(self.ed + " yorumğ", "ASCII")
        self.assertRejected("", "required")
        self.assertRejected("ssh-ed25519  " + self.ed.split()[1], "single space")


class KnownHostsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = canonical_host_key(openssh(ed25519.Ed25519PrivateKey.generate().public_key()))

    def test_standard_and_nonstandard_ports(self):
        self.assertEqual(known_hosts_line("192.0.2.10", 22, self.key), f"192.0.2.10 {self.key.openssh}\n")
        self.assertEqual(known_hosts_line("192.0.2.10", 2222, self.key), f"[192.0.2.10]:2222 {self.key.openssh}\n")

    def test_host_part_validation(self):
        for ip in ("2001:db8::1", "example.com", "192.0.2.10\n", "*", "192.0.2.10 extra"):
            with self.subTest(ip=repr(ip)), self.assertRaises(ValueError):
                known_hosts_line(ip, 22, self.key)
        for port in (0, 65536, "22", True, None):
            with self.subTest(port=port), self.assertRaises(HostKeyError):
                known_hosts_line("192.0.2.10", port, self.key)

    def test_requires_canonical_key_object(self):
        with self.assertRaises(TypeError):
            known_hosts_line("192.0.2.10", 22, self.key.openssh)

    def test_file_permissions_content_and_cleanup(self):
        with known_hosts_file("192.0.2.10", 2222, self.key) as path:
            directory = os.path.dirname(path)
            self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(Path(path).read_text(), f"[192.0.2.10]:2222 {self.key.openssh}\n")
        self.assertFalse(os.path.exists(directory))

    def test_cleanup_on_error_and_timeout(self):
        for error in (RuntimeError("scan failed"), subprocess.TimeoutExpired(["ssh"], 150)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    with known_hosts_file("192.0.2.10", 22, self.key) as path:
                        directory = os.path.dirname(path)
                        raise error
                self.assertFalse(os.path.exists(directory))

    def test_each_job_gets_its_own_file(self):
        with known_hosts_file("192.0.2.10", 22, self.key) as first, known_hosts_file("192.0.2.10", 22, self.key) as second:
            self.assertNotEqual(os.path.dirname(first), os.path.dirname(second))

    def test_canonical_key_is_immutable(self):
        with self.assertRaises(Exception):
            self.key.openssh = "ssh-ed25519 AAAA"
        self.assertIsInstance(self.key, CanonicalHostKey)


if __name__ == "__main__":
    unittest.main()
