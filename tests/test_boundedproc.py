"""boundedproc: süreç grubu, ortak deadline, çıktı sınırı, reader hataları ve minimal ortam."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import boundedproc
from boundedproc import OutputLimitExceeded, ReaderError, diagnostic_text, minimal_env, run_bounded


def python(code):
    return [sys.executable, "-c", code]


def alive(pid):
    """Süreç gerçekten çalışıyor mu (zombie sayılmaz)."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state not in ("Z", "X")


def wait_dead(pid, seconds=3):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


# Arka planda uzun yaşayan bir torun süreç başlatır ve PID'ini dosyaya yazar
SPAWN_GRANDCHILD = """
import subprocess, sys
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
open(sys.argv[1], 'w').write(str(child.pid))
"""


class RunBoundedTests(unittest.TestCase):
    def test_returns_bytes_and_input(self):
        p = run_bounded(python("import sys; d=sys.stdin.read(); sys.stdout.write(d.upper()); sys.stderr.write('e')"),
                        timeout=10, max_bytes=1024, input="abc")
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, b"ABC", b"e"))

    def test_nonzero_exit_is_returned_not_raised(self):
        self.assertEqual(run_bounded(python("raise SystemExit(7)"), timeout=10, max_bytes=1024).returncode, 7)

    def test_invalid_utf8_preserved_as_bytes(self):
        p = run_bounded(python("import sys; sys.stdout.buffer.write(b'{\"a\":\"\\xff\"}')"), timeout=10, max_bytes=1024)
        self.assertEqual(p.stdout, b'{"a":"\xff"}')
        text, valid = diagnostic_text(p.stdout)
        self.assertFalse(valid)
        self.assertIn("\ufffd", text)
        self.assertEqual(diagnostic_text(b"ok"), ("ok", True))

    def test_runs_in_own_process_group(self):
        p = run_bounded(python("import os; print(os.getpgid(0) == os.getpid())"), timeout=10, max_bytes=1024)
        self.assertEqual(p.stdout.strip(), b"True")

    def test_stdout_limit_kills_process(self):
        start = time.monotonic()
        with self.assertRaises(OutputLimitExceeded):
            run_bounded(python("import sys\nwhile True: sys.stdout.write('x'*65536)"), timeout=30, max_bytes=256 * 1024)
        self.assertLess(time.monotonic() - start, 10)

    def test_stderr_limit(self):
        with self.assertRaises(OutputLimitExceeded):
            run_bounded(python("import sys; sys.stderr.write('y'*300000)"), timeout=10, max_bytes=100000)

    def test_exact_limit_allowed(self):
        self.assertEqual(len(run_bounded(python("import sys; sys.stdout.write('z'*5000)"), timeout=10, max_bytes=5000).stdout), 5000)

    def test_timeout_kills_process(self):
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded(python("import time; time.sleep(30)"), timeout=1, max_bytes=1024)
        self.assertLess(time.monotonic() - start, 5)

    def grandchild(self, code_suffix, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "pid"
            error = None
            try:
                run_bounded([sys.executable, "-c", SPAWN_GRANDCHILD + code_suffix, str(pidfile)], **kwargs)
            except Exception as exc:
                error = exc
            return int(pidfile.read_text()), error

    def test_grandchild_killed_on_timeout(self):
        pid, error = self.grandchild("\nimport time; time.sleep(30)", timeout=1, max_bytes=1024)
        self.assertIsInstance(error, subprocess.TimeoutExpired)
        self.assertTrue(wait_dead(pid))

    def test_grandchild_killed_after_normal_exit(self):
        # Ana süreç hemen çıkar ama torun boruyu açık tutar; sonuç beklemeden döner ve torun öldürülür
        start = time.monotonic()
        pid, error = self.grandchild("", timeout=20, max_bytes=1024)
        self.assertIsNone(error)
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(wait_dead(pid))

    def test_grandchild_killed_on_output_overflow(self):
        pid, error = self.grandchild("\nimport sys\nwhile True: sys.stdout.write('x'*65536)", timeout=20, max_bytes=100000)
        self.assertIsInstance(error, OutputLimitExceeded)
        self.assertTrue(wait_dead(pid))

    def test_blocked_stdin_bounded_by_deadline(self):
        # Alt süreç girdiyi hiç okumaz; boru tamponundan büyük girdi yazma işlemini bloke eder
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded(python("import time; time.sleep(30)"), timeout=1, max_bytes=1024, input=b"x" * (4 * 1024 * 1024))
        self.assertLess(time.monotonic() - start, 5)

    def test_stdin_not_read_but_process_exits(self):
        p = run_bounded(python("pass"), timeout=10, max_bytes=1024, input=b"x" * (4 * 1024 * 1024))
        self.assertEqual(p.returncode, 0)

    def test_reader_error_propagates(self):
        original = boundedproc._Reader.run

        def failing(self):
            self.error = OSError("simulated read failure")
            self.stream.close()

        with mock.patch.object(boundedproc._Reader, "run", failing):
            with self.assertRaises(ReaderError) as ctx:
                run_bounded(python("print('x')"), timeout=10, max_bytes=1024)
        self.assertIsInstance(ctx.exception.__cause__, OSError)
        self.assertIs(boundedproc._Reader.run, original)

    def test_invalid_arguments(self):
        for kwargs in ({"max_bytes": 0, "timeout": 5}, {"max_bytes": -1, "timeout": 5}, {"max_bytes": 1.5, "timeout": 5},
                       {"max_bytes": True, "timeout": 5}, {"max_bytes": 10, "timeout": 0}, {"max_bytes": 10, "timeout": None}):
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                run_bounded(python("pass"), **kwargs)


class LifecycleTests(unittest.TestCase):
    """PID yaşam döngüsü: reap edilmiş süreç grubuna asla sinyal gönderilmez."""

    def spy(self):
        calls, violations = [], []
        real = boundedproc._signal_group

        def checked(pid):
            # WNOWAIT ile sorgu: süreç hâlâ reap edilmemiş çocuğumuz olmalı
            try:
                os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                violations.append(pid)
            calls.append(pid)
            real(pid)

        return calls, violations, mock.patch.object(boundedproc, "_signal_group", checked)

    def run_case(self, code, **kwargs):
        try:
            run_bounded(python(code), **kwargs)
        except (subprocess.TimeoutExpired, OutputLimitExceeded):
            pass

    def test_no_signal_after_reap(self):
        cases = {
            "normal": ("print('ok')", {"timeout": 10, "max_bytes": 1024}),
            "nonzero": ("raise SystemExit(3)", {"timeout": 10, "max_bytes": 1024}),
            "timeout": ("import time; time.sleep(30)", {"timeout": 0.5, "max_bytes": 1024}),
            "overflow": ("import sys\nwhile True: sys.stdout.write('x'*65536)", {"timeout": 10, "max_bytes": 100000}),
            "stdin": ("import time; time.sleep(30)", {"timeout": 0.5, "max_bytes": 1024, "input": b"x" * (4 * 1024 * 1024)}),
        }
        for name, (code, kwargs) in cases.items():
            calls, violations, patcher = self.spy()
            with self.subTest(case=name), patcher:
                self.run_case(code, **kwargs)
                self.assertGreaterEqual(len(calls), 1)
                self.assertEqual(violations, [])

    def test_concurrent_overflow_and_exit(self):
        # Her iki akış aynı anda taşar ve süreç hemen çıkar: reader callback'leri ile ana thread
        # aynı anda temizlik yapmaya çalışır; reap sonrası sinyal ve beklenmeyen hata olmamalı
        code = "import os; os.write(1, b'x'*300000); os.write(2, b'y'*300000)"
        for _ in range(25):
            calls, violations, patcher = self.spy()
            with patcher:
                try:
                    run_bounded(python(code), timeout=10, max_bytes=100000)
                except OutputLimitExceeded:
                    pass
            self.assertEqual(violations, [])

    def test_exception_path_reaps_child(self):
        started = []
        real_popen = subprocess.Popen

        def tracking(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            started.append(proc)
            return proc

        with mock.patch.object(boundedproc.subprocess, "Popen", tracking), \
             mock.patch.object(boundedproc, "_wait_exit_without_reaping", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                run_bounded(python("import time; time.sleep(30)"), timeout=10, max_bytes=1024)
        proc = started[0]
        self.assertIsNotNone(proc.returncode)
        # Süreç zaten reap edildi: çocuk olarak artık bulunmamalı (zombie yok)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG)

    def test_child_reaped_exactly_once(self):
        waits = []
        real_wait = subprocess.Popen.wait

        def counting(self, *args, **kwargs):
            waits.append(self.pid)
            return real_wait(self, *args, **kwargs)

        with mock.patch.object(subprocess.Popen, "wait", counting):
            run_bounded(python("print('x')"), timeout=10, max_bytes=1024)
            try:
                run_bounded(python("import time; time.sleep(30)"), timeout=0.5, max_bytes=1024)
            except subprocess.TimeoutExpired:
                pass
        self.assertEqual(len(waits), 2)

    def test_non_finite_timeouts_rejected(self):
        for value in (float("nan"), float("inf"), float("-inf"), -1, 0):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run_bounded(python("pass"), timeout=value, max_bytes=1024)


class EnvironmentTests(unittest.TestCase):
    def test_minimal_env_excludes_secrets(self):
        with mock.patch.dict(os.environ, {"QA_BROKER_URL": "redis://:pw@x/0", "POSTGRES_PASSWORD": "pw", "DJANGO_SECRET_KEY": "k", "PATH": "/usr/bin"}):
            env = minimal_env({"QA_SCANNER_WORKER": "1"})
        self.assertEqual((env["PATH"], env["QA_SCANNER_WORKER"]), ("/usr/bin", "1"))
        self.assertFalse({"QA_BROKER_URL", "POSTGRES_PASSWORD", "DJANGO_SECRET_KEY"} & set(env))

    def test_child_sees_only_minimal_env(self):
        with mock.patch.dict(os.environ, {"POSTGRES_PASSWORD": "pw"}):
            p = run_bounded(python("import os; print(sorted(os.environ))"), timeout=10, max_bytes=4096, env=minimal_env())
        self.assertNotIn(b"POSTGRES_PASSWORD", p.stdout)


class ScannerRunTests(unittest.TestCase):
    def test_scanner_run_reports_output_limit(self):
        import scanner
        with mock.patch.object(scanner, "MAX_COMMAND_OUTPUT", 1000):
            result = scanner.run(python("print('x'*5000)"), timeout=10)
        self.assertIsNone(result["exit"])
        self.assertIn("output limit exceeded", result["output"])

    def test_scanner_run_marks_invalid_utf8(self):
        import scanner
        result = scanner.run(python("import sys; sys.stdout.buffer.write(b'banner \\xff')"), timeout=10)
        self.assertEqual((result["exit"], result["output_utf8_valid"]), (0, False))
        self.assertTrue(scanner.run(python("print('ok')"), timeout=10)["output_utf8_valid"])


if __name__ == "__main__":
    unittest.main()
