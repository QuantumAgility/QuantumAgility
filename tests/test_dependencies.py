import unittest
from unittest.mock import patch
from importlib.metadata import PackageNotFoundError
from quantumagility.dependencies import inventory, version_command

class RuntimeInventoryTests(unittest.TestCase):
    def test_missing_executable(self):
        with patch("subprocess.run", side_effect=FileNotFoundError):
            self.assertIsNone(version_command(["openssl","version"]))
    def test_missing_packages(self):
        with patch("quantumagility.dependencies.metadata.version", side_effect=PackageNotFoundError), patch("quantumagility.dependencies.version_command", return_value=None):
            r = inventory()
            self.assertEqual(r["packages"],[])
            self.assertIsNone(r["openssl_cli"])
    def test_actual_runtime(self):
        r = inventory()
        self.assertTrue(r["python_ssl"])
        self.assertIn("local",r["scope"])
