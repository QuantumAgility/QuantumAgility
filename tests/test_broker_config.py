"""Broker kimlikleri: secret dosyasından URL okuma ve Redis ACL kurallarının en az yetki özellikleri."""
import hashlib
import os
import re
import stat
import tempfile
import unittest

from quantumweb.brokerconf import BrokerConfigError, lab_broker, read_url
from tools import redis_secrets as rs

def slurp(path):
    with open(path) as f:
        return f.read()


URL = "redis://qa-web:" + "a" * 64 + "@redis:6379/0"


class ReadUrlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "url")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_file_is_read_and_stripped(self):
        self.write(URL.encode() + b"\n")
        self.assertEqual(read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": self.path}), URL)

    def test_env_fallback_and_absent(self):
        self.assertEqual(read_url("QA_BROKER_URL", {"QA_BROKER_URL": "memory://"}), "memory://")
        self.assertIsNone(read_url("QA_SCANNER_BROKER_URL", {}))

    def test_both_sources_rejected(self):
        self.write(URL.encode())
        with self.assertRaises(BrokerConfigError):
            read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": self.path, "QA_BROKER_URL": URL})

    def test_bad_files_rejected_without_leaking_contents(self):
        cases = {"empty": b"", "two lines": URL.encode() + b"\n" + URL.encode(), "not redis": b"amqp://u:p@x//",
                 "too large": b"redis://" + b"x" * 5000, "binary": b"redis://\xff"}
        for name, data in cases.items():
            with self.subTest(name):
                self.write(data)
                with self.assertRaises(BrokerConfigError) as ctx:
                    read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": self.path})
                self.assertNotIn("aaaa", str(ctx.exception))
        with self.assertRaises(BrokerConfigError):
            read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": os.path.join(self.tmp.name, "missing")})
        with self.assertRaises(BrokerConfigError):
            read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": self.tmp.name})      # dizin
        os.symlink(self.path, self.path + ".link")
        self.write(URL.encode())
        with self.assertRaises(BrokerConfigError):
            read_url("QA_BROKER_URL", {"QA_BROKER_URL_FILE": self.path + ".link"})

    def test_lab_broker_required_unless_disabled(self):
        with self.assertRaises(BrokerConfigError):
            lab_broker({})
        self.assertEqual(lab_broker({"QA_BROKER_DISABLED": "1"}), "memory://")
        with self.assertRaises(BrokerConfigError):
            lab_broker({"QA_BROKER_DISABLED": "1", "QA_BROKER_URL": URL})


class AclRuleTests(unittest.TestCase):
    def acl(self, instance):
        users = {u for (i, u) in rs.URL_FILES if i == instance}
        return rs.acl_text(instance, {u: hashlib.sha256(u.encode()).hexdigest() for u in users})

    def rules(self, instance):
        return {line.split()[1]: line.split() for line in self.acl(instance).splitlines()}

    def test_default_user_disabled(self):
        for inst in rs.INSTANCES:
            d = self.rules(inst)["default"]
            self.assertEqual(d[2:], ["off", "resetkeys", "resetchannels", "-@all"])

    def test_no_broad_or_dangerous_permissions(self):
        forbidden = {"+@all", "allcommands", "allkeys", "~*", "&*", "allchannels", "+@dangerous", "+@admin",
                     "+eval", "+keys", "+flushall", "+flushdb", "+config", "+acl", "+debug", "+module", "+shutdown",
                     "+monitor", "+subscribe", "+psubscribe", "+publish", "+select", "+migrate", "+script|flush"}
        for inst in rs.INSTANCES:
            for user, rule in self.rules(inst).items():
                with self.subTest(inst=inst, user=user):
                    self.assertFalse(forbidden & set(rule))
                    self.assertTrue({"resetkeys", "resetchannels", "-@all"} <= set(rule))
                    self.assertFalse([t for t in rule if t.startswith(">")], "plaintext password in ACL")
                    if user != "default":
                        self.assertEqual(len([t for t in rule if re.fullmatch(r"#[0-9a-f]{64}", t)]), 1)

    def test_producer_cannot_consume_or_touch_unacked(self):
        for inst in rs.INSTANCES:
            web = set(self.rules(inst)["qa-web"])
            self.assertFalse({"+brpop", "+hget", "+hdel", "+zrange", "+evalsha"} & web)
            self.assertFalse({"~unacked", "~unacked_index", "~unacked_mutex"} & web)

    def test_queue_keys_are_instance_specific(self):
        lab, scan = self.acl("redis"), self.acl("redis-scanner")
        self.assertIn("~celery*", lab)
        self.assertNotIn("scanner", lab)
        self.assertIn("~scanner*", scan)
        self.assertNotIn("~celery", scan)
        self.assertIn("qa-lab-worker", lab)
        self.assertNotIn("qa-scanner-worker", lab)
        self.assertNotIn("qa-lab-worker", scan)

    def test_unsafe_secret_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "secrets")
            os.symlink(tmp, d)
            with self.assertRaises(SystemExit):
                rs.generate(d)

    def test_generate_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "secrets")
            created = rs.generate(d)
            self.assertEqual(sorted(created), sorted([*rs.ACL_FILES.values(), *rs.URL_FILES.values()]))
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
            urls = {}
            for (inst, user), name in rs.URL_FILES.items():
                text = slurp(os.path.join(d, name)).strip()
                m = re.fullmatch(rf"redis://{user}:([0-9a-f]{{64}})@{inst}:6379/0", text)
                self.assertTrue(m, name)
                urls[(inst, user)] = m.group(1)
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode), 0o444)
                acl = slurp(os.path.join(d, rs.ACL_FILES[inst]))
                self.assertIn("#" + hashlib.sha256(m.group(1).encode()).hexdigest(), acl)
                self.assertNotIn(m.group(1), acl)
            self.assertEqual(len(set(urls.values())), 4, "every identity has its own password")
            self.assertEqual(rs.generate(d), [], "existing secrets are never overwritten")
            os.chmod(os.path.join(d, "broker-scanner-web.url"), 0o600)
            os.unlink(os.path.join(d, "broker-scanner-web.url"))
            with self.assertRaises(SystemExit):
                rs.generate(d)


if __name__ == "__main__":
    unittest.main()
