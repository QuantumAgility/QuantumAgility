"""boundedproc: çıktı sınırı, zaman aşımı ve minimal ortam."""
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from boundedproc import OutputLimitExceeded, minimal_env, run_bounded


def python(code):
    return [sys.executable, "-c", code]


class RunBoundedTests(unittest.TestCase):
    def test_normal_run_and_input(self):
        p = run_bounded(python("import sys; d=sys.stdin.read(); print(d.upper()); print('e', file=sys.stderr)"),
                        timeout=10, max_bytes=1024, input="abc")
        self.assertEqual((p.returncode, p.stdout.strip(), p.stderr.strip()), (0, "ABC", "e"))

    def test_nonzero_exit_is_returned_not_raised(self):
        self.assertEqual(run_bounded(python("raise SystemExit(7)"), timeout=10, max_bytes=1024).returncode, 7)

    def test_stdout_limit_kills_process(self):
        start = time.monotonic()
        with self.assertRaises(OutputLimitExceeded):
            # Sınırsız çıktı üreten süreç sınırda öldürülmeli, zaman aşımını beklememeli
            run_bounded(python("import sys\nwhile True: sys.stdout.write('x'*65536)"), timeout=30, max_bytes=256 * 1024)
        self.assertLess(time.monotonic() - start, 10)

    def test_stderr_limit(self):
        with self.assertRaises(OutputLimitExceeded):
            run_bounded(python("import sys; sys.stderr.write('y'*300000)"), timeout=10, max_bytes=100000)

    def test_exact_limit_allowed(self):
        p = run_bounded(python("import sys; sys.stdout.write('z'*5000)"), timeout=10, max_bytes=5000)
        self.assertEqual(len(p.stdout), 5000)

    def test_timeout_kills_process(self):
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded(python("import time; time.sleep(30)"), timeout=1, max_bytes=1024)
        self.assertLess(time.monotonic() - start, 10)

    def test_invalid_limit(self):
        for value in (0, -1, 1.5, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run_bounded(python("pass"), timeout=5, max_bytes=value)

    def test_minimal_env_excludes_secrets(self):
        with mock.patch.dict(os.environ, {"QA_BROKER_URL": "redis://:pw@x/0", "POSTGRES_PASSWORD": "pw", "DJANGO_SECRET_KEY": "k", "PATH": "/usr/bin"}):
            env = minimal_env({"QA_SCANNER_WORKER": "1"})
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["QA_SCANNER_WORKER"], "1")
        self.assertFalse({"QA_BROKER_URL", "POSTGRES_PASSWORD", "DJANGO_SECRET_KEY"} & set(env))

    def test_child_sees_only_minimal_env(self):
        with mock.patch.dict(os.environ, {"POSTGRES_PASSWORD": "pw"}):
            p = run_bounded(python("import os; print(sorted(os.environ))"), timeout=10, max_bytes=4096, env=minimal_env())
        self.assertNotIn("POSTGRES_PASSWORD", p.stdout)


class ScannerRunLimitTests(unittest.TestCase):
    def test_scanner_run_reports_output_limit(self):
        import scanner
        with mock.patch.object(scanner, "MAX_COMMAND_OUTPUT", 1000):
            result = scanner.run(python("print('x'*5000)"), timeout=10)
        self.assertIsNone(result["exit"])
        self.assertIn("output limit exceeded", result["output"])


if __name__ == "__main__":
    unittest.main()
