"""Deploy öncesi compose scanner kontrolünün fail-closed davranış testleri."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tools.check_compose_scanner_off import REQUIRED_SERVICES, check, main


def config(**overrides):
    # Beklenen production yapılandırmasının sentetik karşılığı
    services = {name: {"environment": {"QA_ACTIVE_SCANNER": "0", "DJANGO_SECRET_KEY": "s3cret-value"}}
                for name in REQUIRED_SERVICES}
    services.update({"db": {}, "redis": {}, "proxy": {}})
    for name, value in overrides.items():
        if value is None:
            services.pop(name, None)
        else:
            services[name] = value
    return {"services": services}


def run_main(payload):
    out = io.StringIO()
    stdin = io.StringIO(payload if isinstance(payload, str) else json.dumps(payload))
    with mock.patch("sys.stdin", stdin), redirect_stdout(out):
        code = main()
    return code, out.getvalue()


class ComposeScannerCheckTests(unittest.TestCase):
    def test_expected_configuration_passes(self):
        code, out = run_main(config())
        self.assertEqual(code, 0)
        self.assertIn("scanner off: ok", out)

    def test_secret_values_are_not_printed(self):
        _, out = run_main(config(scanner={"environment": {"QA_ACTIVE_SCANNER": "1"}}))
        self.assertNotIn("s3cret-value", out)

    def test_scanner_service_fails(self):
        _, problems = check(config(scanner={"environment": {"QA_ACTIVE_SCANNER": "0"}}))
        self.assertTrue(any("scanner service" in p for p in problems))

    def test_probe_components_fail(self):
        for name in ("probe", "probe-net", "redis-scanner"):
            with self.subTest(service=name):
                _, problems = check(config(**{name: {}}))
                self.assertTrue(any(name in p for p in problems))

    def test_each_required_service_missing_fails(self):
        for name in REQUIRED_SERVICES:
            with self.subTest(service=name):
                code, out = run_main(config(**{name: None}))
                self.assertEqual(code, 1)
                self.assertIn(f"{name}: service missing", out)

    def test_active_scanner_values_fail(self):
        for value in ("1", "", "true", None, 0):
            with self.subTest(value=value):
                env = {} if value is None else {"QA_ACTIVE_SCANNER": value}
                _, problems = check(config(web={"environment": env}))
                self.assertTrue(problems)

    def test_list_environment_supported(self):
        ok = {"environment": ["QA_ACTIVE_SCANNER=0"]}
        self.assertEqual(check(config(init=ok, web=ok, worker=ok))[1], [])
        bad = {"environment": ["QA_ACTIVE_SCANNER=1"]}
        self.assertTrue(check(config(worker=bad))[1])

    def test_malformed_inputs_fail(self):
        for payload in ("", "not json", "[]", "null", json.dumps({"services": []}),
                        json.dumps({"services": {"init": [], "web": {}, "worker": {}}}),
                        json.dumps(config(web={"environment": 5}))):
            with self.subTest(payload=payload[:40]):
                code, _ = run_main(payload)
                self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
