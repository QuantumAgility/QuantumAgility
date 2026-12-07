import tempfile
import unittest
from pathlib import Path
from tools.check_config_permissions import check, FILES

class ConfigPermissionsTests(unittest.TestCase):
    def test_restrictive_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("public config")
                p.chmod(0o600)
            secret = root / "secret"
            secret.write_text("secret")
            secret.chmod(0o600)
            with self.assertRaises(ValueError):
                check(root)
            check(root, fix=True)
            check(root)
            self.assertEqual(secret.stat().st_mode & 0o777, 0o600)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "secret"
            target.write_text("secret")
            target.chmod(0o600)
            (root / FILES[0]).symlink_to(target)
            with self.assertRaises(OSError):
                check(root, fix=True)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
