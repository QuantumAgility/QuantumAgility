import unittest
from unittest.mock import patch
from fire_drill import drill

class FireDrillTests(unittest.TestCase):
    def test_disallow_same_group(self):
        with self.assertRaises(ValueError):
            drill("X25519", "X25519")
    def test_disallow_unknown_group(self):
        with self.assertRaises(ValueError):
            drill("RSA", "X25519")
    def test_does_not_claim_production_rollback(self):
        with patch("fire_drill.command") as command, patch("fire_drill.stage") as stage, patch("fire_drill.probe") as probe, patch("fire_drill.stop_server"):
            command.return_value={"exit":0,"output":"","elapsed_ms":0}
            fake_proc=object()
            stage.return_value=(fake_proc,{"started":True,"startup_ms":1})
            probe.side_effect=([{"success":True},{"success":False}]*3)
            with patch("os.chmod"), patch("pathlib.Path.read_bytes",return_value=b"fake"):
                result=drill()
            self.assertTrue(result["passed"])
            self.assertFalse(result["production_rollback_verified"])
