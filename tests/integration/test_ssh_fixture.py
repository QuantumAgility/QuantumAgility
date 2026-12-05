"""İzole OpenSSH fixture ile gerçek SSH transport testi.

Yalnızca sshd bulunan test image'ında (Dockerfile.sshtest) çalışır; production image'da atlanır.
sshd, root olmayan kullanıcı olarak yalnızca 127.0.0.1 üzerinde ve test boyunca çalışır.
Hiçbir kimlik doğrulama yöntemi açık değildir; scanner kullanıcı oturumu açamaz.
"""
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from scanner import ssh_scan
from sshkeys import canonical_host_key, known_hosts_file

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(SSHD and shutil.which("ssh-keygen"), "sshd fixture yalnızca test image'ında bulunur")
class SSHFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qa-sshd-")
        d = Path(cls.tmp.name)
        for name in ("host", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"fixture-{name}", "-f", str(d / name)], check=True)
        cls.port = free_port()
        cls.log = d / "sshd.log"
        config = d / "sshd_config"
        config.write_text("\n".join([
            f"Port {cls.port}", "ListenAddress 127.0.0.1", f"HostKey {d / 'host'}", f"PidFile {d / 'sshd.pid'}",
            "StrictModes no", "UsePAM no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PubkeyAuthentication no", "HostbasedAuthentication no", "PermitRootLogin no", "LogLevel VERBOSE", "",
        ]))
        cls.proc = subprocess.Popen([SSHD, "-D", "-f", str(config), "-E", str(cls.log)])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            cls.proc.kill()
            raise RuntimeError("sshd fixture did not start")
        # Worker ile aynı yol: kullanıcı girdisi (yorumlu .pub satırı) kanonikleştirilir
        cls.host_key = canonical_host_key((d / "host.pub").read_text().strip())
        cls.other_key = canonical_host_key((d / "other.pub").read_text().strip())

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.tmp.cleanup()

    def scan(self, key):
        with known_hosts_file("127.0.0.1", self.port, key) as path:
            self.assertEqual(Path(path).read_text().split(" ")[0], f"[127.0.0.1]:{self.port}")
            return ssh_scan("127.0.0.1", self.port, path)

    def test_correct_host_key_completes_hybrid_kex(self):
        result = self.scan(self.host_key)
        self.assertEqual(result["host_key_status"], "verified")
        self.assertTrue(result["host_key_verified"])
        self.assertEqual(result["negotiated_kex"], "mlkem768x25519-sha256")
        self.assertEqual(result["status"], "hybrid_verified")
        self.assertIn("mlkem768x25519-sha256", result["server_offered_kex"])
        self.assertEqual(result["host_key_algorithm"], "ssh-ed25519")

    def test_wrong_host_key_rejected(self):
        result = self.scan(self.other_key)
        self.assertEqual(result["host_key_status"], "mismatch")
        self.assertFalse(result["host_key_verified"])
        self.assertNotEqual(result["status"], "hybrid_verified")

    def test_unknown_host_rejected(self):
        # Başka bir port için kayıt: bu host:port için bilinen anahtar yok
        with known_hosts_file("127.0.0.1", self.port + 1 if self.port < 65535 else self.port - 1, self.host_key) as path:
            result = ssh_scan("127.0.0.1", self.port, path)
        self.assertEqual(result["host_key_status"], "unknown_host")
        self.assertFalse(result["host_key_verified"])

    def test_no_user_authentication(self):
        result = self.scan(self.host_key)
        self.assertFalse(result["user_authenticated"])
        self.assertNotEqual(result["evidence"]["exit"], 0)
        output = result["evidence"]["output"]
        self.assertNotIn("Authenticated to", output)
        self.assertNotIn("Offering public key", output)
        self.assertNotIn("Next authentication method: password", output)
        time.sleep(0.2)
        self.assertNotIn("Accepted", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
