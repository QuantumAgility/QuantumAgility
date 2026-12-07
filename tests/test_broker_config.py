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
            self.assertEqual(d[2:6], ["off", "resetkeys", "resetchannels", "-@all"])
            # Parola, nopass veya kanal izni yok: kimse default olarak kimlik doğrulayamaz
            self.assertFalse([t for t in d if t.startswith((">", "#", "&")) or t in ("nopass", "on", "allchannels")])

    def test_default_user_can_replay_every_write_of_the_aof(self):
        """Redis 7.4 AOF'taki MULTI/EXEC bloklarını `default` kullanıcının izinleriyle yeniden yürütür; izin yoksa
        işlemdeki yazmalar (kombu unacked/restore) yeniden başlatmada sessizce kaybolur (rehearsal bulgusu).
        Default kapalıdır; izinleri yalnızca uygulama kullanıcılarının yazma komutları ve anahtarlarıdır."""
        replicated = {"+select", "+multi", "+exec", "+lpush", "+rpush", "+rpop", "+sadd", "+hset", "+hdel",
                      "+zadd", "+zrem", "+set", "+del", "+pexpireat"}
        for inst in rs.INSTANCES:
            rules = self.rules(inst)
            d = rules["default"]
            perms = {t for t in d if t.startswith("+")}
            keys = {t for t in d if t.startswith("~")}
            with self.subTest(inst=inst):
                self.assertEqual(perms, replicated)
                users = {k for u, r in rules.items() if u != "default" for k in r if k.startswith("~")}
                self.assertEqual(keys, users)
                self.assertFalse({"+brpop", "+get", "+hget", "+zrange", "+llen", "+smembers", "+evalsha",
                                  "+script|load", "+ping", "+hello", "+client|setinfo"} & perms)

    def test_no_broad_or_dangerous_permissions(self):
        forbidden = {"+@all", "allcommands", "allkeys", "~*", "&*", "allchannels", "+@dangerous", "+@admin",
                     "+eval", "+keys", "+flushall", "+flushdb", "+config", "+acl", "+debug", "+module", "+shutdown",
                     "+monitor", "+subscribe", "+psubscribe", "+publish", "+migrate", "+script|flush"}
        for inst in rs.INSTANCES:
            for user, rule in self.rules(inst).items():
                with self.subTest(inst=inst, user=user):
                    self.assertFalse(forbidden & set(rule))
                    if user != "default":
                        self.assertNotIn("+select", rule)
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
            self.assertEqual(rs.verify(d), [])
            os.chmod(os.path.join(d, "broker-scanner-web.url"), 0o600)
            os.unlink(os.path.join(d, "broker-scanner-web.url"))
            with self.assertRaises(SystemExit):
                rs.generate(d)



class PublishRemoteBoundsTests(unittest.TestCase):
    def test_job_id_range_matches_execute_job(self):
        from scans.brokers import MAX_JOB_ID, publish_remote
        self.assertEqual(MAX_JOB_ID, 2**63 - 1)
        for bad in (0, -1, 2**63, True, "7", 7.0, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                publish_remote(bad)


class VerifyTests(unittest.TestCase):
    """Mevcut secret setinin içerik/özet tutarlılığı (generate dosyaları yeniden yazmadığı için ayrıca denetlenir)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.join(self.tmp.name, "secrets")
        rs.generate(self.d)

    def tearDown(self):
        self.tmp.cleanup()

    def rewrite(self, name, fn):
        path = os.path.join(self.d, name)
        content = fn(slurp(path))
        os.chmod(path, 0o600)
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, 0o444)

    def test_outdated_default_rule_is_reported(self):
        # Commit 3 ile üretilmiş eski biçim: AOF replay izinleri olmayan default kullanıcı
        self.rewrite("redis-lab.acl", lambda c: "\n".join(["user default off resetkeys resetchannels -@all"] + c.splitlines()[1:]) + "\n")
        problems = rs.verify(self.d)
        self.assertTrue(any("redis-lab.acl" in p for p in problems))

    def test_password_hash_mismatch_is_reported_without_secrets(self):
        url = slurp(os.path.join(self.d, "broker-lab-worker.url")).strip()
        self.rewrite("broker-lab-worker.url", lambda c: c.replace(url.split(":")[2].split("@")[0], "b" * 64))
        problems = rs.verify(self.d)
        self.assertTrue(problems)
        self.assertNotIn("b" * 64, " ".join(problems))
        self.assertNotIn(url, " ".join(problems))

    def test_wrong_user_or_host_in_url_is_reported(self):
        for name, old, new in (("broker-scanner-web.url", "@redis-scanner:", "@redis:"), ("broker-lab-web.url", "qa-web:", "qa-lab-worker:")):
            with self.subTest(name=name):
                self.setUp()
                self.rewrite(name, lambda c: c.replace(old, new))
                self.assertTrue(rs.verify(self.d))

    def test_unsafe_permissions_are_reported(self):
        os.chmod(os.path.join(self.d, "broker-lab-web.url"), 0o644)
        self.assertTrue(rs.verify(self.d))

    def test_unsafe_file_types_rejected_without_blocking(self):
        path = os.path.join(self.d, "broker-lab-web.url")
        os.unlink(path)
        os.mkfifo(path, 0o444)
        self.assertTrue(rs.verify(self.d))
        os.unlink(path)
        os.symlink("/dev/zero", path)
        self.assertTrue(rs.verify(self.d))

    def test_invalid_encoding_and_oversize(self):
        path = os.path.join(self.d, "broker-lab-web.url")
        for data in (b"\xff", b"x" * 4097):
            os.chmod(path, 0o600)
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, 0o444)
            self.assertTrue(rs.verify(self.d))

    def test_reused_credentials_even_with_matching_acl(self):
        import hashlib
        password = "a" * 64
        for user in ("qa-web", "qa-lab-worker"):
            name = rs.URL_FILES[("redis", user)]
            self.rewrite(name, lambda _: rs.broker_url("redis", user, password) + "\n")
        digest = hashlib.sha256(password.encode()).hexdigest()
        self.rewrite("redis-lab.acl", lambda _: rs.acl_text("redis", {"qa-web": digest, "qa-lab-worker": digest}))
        self.assertTrue(any("credential reused" in p for p in rs.verify(self.d)))


if __name__ == "__main__":
    unittest.main()
