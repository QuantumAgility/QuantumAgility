"""Effective compose yapılandırmasında broker kimliklerinin ayrımı (sentetik config)."""
import copy
import unittest

from tools.check_broker_isolation import check

R = "/usr/local/etc/redis/redis.conf"
REDIS = {"command": ["redis-server", R], "healthcheck": {"test": ["CMD-SHELL", "redis-cli ping 2>&1 | grep -q NOAUTH"]},
         "user": "999:1000", "cap_drop": ["ALL"]}


def redis_volumes(volume):
    return [{"type": "volume", "source": volume, "target": "/data"},
            {"type": "bind", "source": "/x/deploy/redis/redis.conf", "target": R, "read_only": True}]


GOOD = {"services": {
    "redis": {**REDIS, "volumes": redis_volumes("redis-lab"), "secrets": [{"source": "redis-lab-acl", "target": "redis.acl"}]},
    "redis-scanner": {**REDIS, "volumes": redis_volumes("redis-scanner"),
                      "secrets": [{"source": "redis-scanner-acl", "target": "redis.acl"}]},
    "web": {"environment": {"QA_BROKER_URL_FILE": "/run/secrets/broker-url",
                            "QA_SCANNER_BROKER_URL_FILE": "/run/secrets/scanner-broker-url"},
            "secrets": [{"source": "broker-lab-web", "target": "broker-url"},
                        {"source": "broker-scanner-web", "target": "scanner-broker-url"}]},
    "worker": {"environment": {"QA_BROKER_URL_FILE": "/run/secrets/broker-url"},
               "secrets": [{"source": "broker-lab-worker", "target": "broker-url"}],
               "command": ["celery", "-A", "quantumweb", "worker", "-Q", "celery", "--without-mingle", "--without-gossip", "--without-heartbeat"]},
    "scanner": {"environment": {"QA_BROKER_URL_FILE": "/run/secrets/broker-url", "POSTGRES_PASSWORD": "p"},
                "secrets": [{"source": "broker-scanner-worker", "target": "broker-url"}],
                "command": ["celery", "-A", "quantumweb", "worker", "-Q", "scanner", "--without-mingle", "--without-gossip", "--without-heartbeat"]},
    "init": {"environment": {"QA_BROKER_DISABLED": "1", "POSTGRES_PASSWORD": "p"}},
    "probe": {"environment": {"QA_PROBE_KERNEL_GATE": "required"}, "network_mode": "service:probe-net"},
    "probe-net": {"networks": {"scan": {}}},
    "db": {"environment": {"POSTGRES_PASSWORD": "p"}}},
    "secrets": {k: {"file": f"/x/secrets/{k}"} for k in ("redis-lab-acl", "redis-scanner-acl", "broker-lab-web",
                                                          "broker-lab-worker", "broker-scanner-web", "broker-scanner-worker")}}


def mutate(fn):
    c = copy.deepcopy(GOOD)
    fn(c["services"])
    return check(c)


class BrokerIsolationCheckTests(unittest.TestCase):
    def test_expected_configuration_passes(self):
        self.assertEqual(check(GOOD), [])

    def test_password_on_redis_command_line(self):
        self.assertTrue(mutate(lambda s: s["redis"].update(command=["redis-server", "--requirepass", "x"])))
        self.assertTrue(mutate(lambda s: s["redis-scanner"].update(command=["redis-server", R, "--masterauth", "x"])))

    def test_healthcheck_with_credentials(self):
        for test in (["CMD", "redis-cli", "-a", "pw", "ping"], ["CMD-SHELL", "redis-cli --pass pw ping"],
                     ["CMD-SHELL", "REDISCLI_AUTH=pw redis-cli ping"], ["CMD", "redis-cli", "-u", "redis://u:p@x", "ping"]):
            with self.subTest(test=test):
                self.assertTrue(mutate(lambda s: s["redis"].update(healthcheck={"test": test})))

    def test_broker_url_in_environment(self):
        self.assertTrue(mutate(lambda s: s["web"]["environment"].update(QA_BROKER_URL="redis://qa-web:pw@redis:6379/0")))
        self.assertTrue(mutate(lambda s: s["worker"]["environment"].update(QA_REDIS_PASSWORD="pw")))
        self.assertTrue(mutate(lambda s: s["db"]["environment"].update(X="redis://a:b@redis/0")))

    def test_secret_assignment(self):
        cases = {
            "lab worker gets scanner credential": lambda s: s["worker"]["secrets"].append({"source": "broker-scanner-worker", "target": "x"}),
            "scanner gets lab credential": lambda s: s["scanner"]["secrets"].append({"source": "broker-lab-worker", "target": "x"}),
            "scanner gets producer credential": lambda s: s["scanner"].update(secrets=[{"source": "broker-scanner-web", "target": "broker-url"}]),
            "probe gets a secret": lambda s: s["probe"].update(secrets=[{"source": "broker-scanner-worker", "target": "y"}]),
            "probe-net gets a secret": lambda s: s["probe-net"].update(secrets=["broker-lab-web"]),
            "init gets broker credential": lambda s: s["init"].update(secrets=[{"source": "broker-lab-web", "target": "broker-url"}]),
            "redis gets scanner acl": lambda s: s["redis"].update(secrets=[{"source": "redis-scanner-acl", "target": "redis.acl"}]),
            "web missing scanner producer": lambda s: s["web"].update(secrets=[{"source": "broker-lab-web", "target": "broker-url"}]),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertTrue(mutate(fn))

    def test_probe_has_no_credentials_or_database(self):
        for env in ({"POSTGRES_PASSWORD": "p"}, {"DJANGO_SECRET_KEY": "k"}, {"QA_BROKER_URL_FILE": "/x"}, {"QA_DB_HOST": "db"}):
            with self.subTest(env=env):
                self.assertTrue(mutate(lambda s: s["probe"]["environment"].update(env)))
        self.assertTrue(mutate(lambda s: s["probe-net"].update(networks={"scan": {}, "backend": {}})))

    def test_pubsub_features_must_be_disabled(self):
        for flag in ("--without-mingle", "--without-gossip", "--without-heartbeat"):
            with self.subTest(flag=flag):
                self.assertTrue(mutate(lambda s: s["scanner"]["command"].remove(flag)))

    def test_missing_services_fail_closed(self):
        for name in ("redis", "redis-scanner", "web", "worker", "scanner", "probe"):
            with self.subTest(name=name):
                self.assertTrue(mutate(lambda s: s.pop(name)))

    def test_secret_targets_match_the_file_variables(self):
        cases = {
            "web lab file points at the scanner secret": lambda s: s["web"]["environment"].update(QA_BROKER_URL_FILE="/run/secrets/scanner-broker-url"),
            "worker reads a path no secret is mounted at": lambda s: s["worker"]["environment"].update(QA_BROKER_URL_FILE="/tmp/url"),
            "worker secret mounted elsewhere": lambda s: s["worker"].update(secrets=[{"source": "broker-lab-worker", "target": "other"}]),
            "scanner without file variable": lambda s: s["scanner"]["environment"].pop("QA_BROKER_URL_FILE"),
            "redis ACL mounted at another target": lambda s: s["redis"].update(secrets=[{"source": "redis-lab-acl", "target": "x.acl"}]),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertTrue(mutate(fn))

    def test_redis_mounts_and_hardening(self):
        cases = {
            "lab broker on the v0.18.1 volume": lambda s: s["redis"].update(volumes=redis_volumes("redis")),
            "brokers share a volume": lambda s: s["redis-scanner"].update(volumes=redis_volumes("redis-lab")),
            "extra host bind": lambda s: s["redis"]["volumes"].append({"type": "bind", "source": "/etc", "target": "/host-etc", "read_only": True}),
            "writable config": lambda s: s["redis"]["volumes"][1].update(read_only=False),
            "runs as root": lambda s: s["redis"].pop("user"),
            "capabilities kept": lambda s: s["redis-scanner"].pop("cap_drop"),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.assertTrue(mutate(fn))

    def test_problems_do_not_print_values(self):
        problems = mutate(lambda s: s["web"]["environment"].update(QA_BROKER_URL="redis://qa-web:topsecret@redis/0"))
        self.assertTrue(problems)
        self.assertNotIn("topsecret", " ".join(problems))


if __name__ == "__main__":
    unittest.main()
