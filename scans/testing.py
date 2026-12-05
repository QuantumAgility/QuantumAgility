"""Django testleri için sentetik ağ politikası (production'da kullanılmaz)."""
import atexit, json, os, tempfile

TEST_POLICY = {
    "schema": "qa-network-policy-1",
    "protected_networks": [{"network": "172.30.10.0/24", "label": "test platform backend"}],
    "private_networks": ["10.20.0.0/16"],
}
# Testler bağlantı kurmaz; global hedef olarak gerçek ama dokunulmayan bir adres kullanılır
GLOBAL_IP = "9.9.9.9"
PRIVATE_IP = "10.20.1.10"


def _write_policy():
    handle = tempfile.NamedTemporaryFile("w", prefix="qa-test-policy-", suffix=".json", delete=False)
    json.dump(TEST_POLICY, handle)
    handle.close()
    atexit.register(lambda: os.path.exists(handle.name) and os.unlink(handle.name))
    return handle.name


TEST_POLICY_PATH = _write_policy()
