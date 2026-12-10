"""Credential-free probe: istek/yanıt şeması, replay journal, socket ve deadline birim testleri.

Gerçek TLS/SSH bağlantısı ve container sınırları tools/probe_integration.sh ile test edilir.
"""
import copy
import json
import os
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import probe_ipc
import probe_service
import scanner
from netpolicy import parse_policy
from probe_ipc import (ProbeError, ProbeResponseError, canonical, check_socket_path, context_of, receive,
                       request_probe, send, validate_response)
from probe_service import ReplayJournal, RequestRejected, execute, handle, prepare_socket, validate
from sshkeys import canonical_host_key

SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
OK_OUTPUT = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n"
SSH_OUTPUT = ("debug1: kex: algorithm: mlkem768x25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\n"
              "debug1: Host '[9.9.9.9]:22' is known and matches the ED25519 host key.\ndebug1: SSH2_MSG_NEWKEYS received\n")


def command(output):
    return {"exit": 0, "output": output, "output_utf8_valid": True, "elapsed_ms": 1.0}


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.policy = parse_policy({"schema": "qa-network-policy-1",
                                    "protected_networks": [{"network": "172.30.0.0/16", "label": "fixture"}]},
                                   sha256="a" * 64)
        self.request = {"job_id": 1, "mode": "tls", "ip": "9.9.9.9", "port": 443, "server_name": "fixture.example",
                        "ssh_host_key": "", "ssh_host_key_sha256": "", "policy_sha256": "a" * 64, "allow_private": False}
        key = canonical_host_key(SSH_KEY)
        self.ssh_request = {**self.request, "mode": "ssh", "port": 22, "server_name": "",
                            "ssh_host_key": key.openssh, "ssh_host_key_sha256": key.fingerprint}

    def report(self, request):
        # Gerçek scanner fonksiyonları çalışır; yalnızca alt süreç çıktısı sabitlenir
        out = SSH_OUTPUT if request["mode"] == "ssh" else OK_OUTPUT
        with patch("scanner.run", return_value=command(out)):
            return execute(request, self.policy)

    def response(self, request):
        return {"job_id": request["job_id"], "context": context_of(request), "report": self.report(request)}


class RequestValidationTests(Fixtures):
    def test_tls_execute_uses_deadline(self):
        with patch("probe_service.tls_scan", return_value={}) as scan:
            report = execute(self.request, self.policy, deadline=123.0)
        scan.assert_called_once_with("9.9.9.9", 443, server_name="fixture.example", deadline=123.0, cancel=None)
        self.assertEqual(report["network_policy"]["kernel_enforcement"], "not_verified")

    def test_invalid_requests(self):
        for changes in ({"job_id": True}, {"job_id": 0}, {"job_id": 2**63}, {"port": True}, {"port": "443"},
                        {"port": 0}, {"ip": "127.0.0.1"}, {"ip": "example.com"}, {"ip": "172.30.1.1"},
                        {"server_name": "-bad"}, {"server_name": "Fixture.Example"}, {"mode": "host"},
                        {"path": "/tmp/a"}, {"allow_private": 1}, {"allow_private": True}, {"mode": "ssh"},
                        {"ssh_host_key": SSH_KEY}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                validate({**self.request, **changes}, self.policy)

    def test_policy_digest_mismatch_is_rejected_with_code(self):
        with self.assertRaises(RequestRejected) as ctx:
            validate({**self.request, "policy_sha256": "b" * 64}, self.policy)
        self.assertEqual(ctx.exception.code, "policy_mismatch")

    def test_ssh_requires_canonical_key(self):
        validate(self.ssh_request, self.policy)
        for changes in ({"ssh_host_key": SSH_KEY + " comment"}, {"ssh_host_key_sha256": "SHA256:x"}, {"server_name": "a.example"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate({**self.ssh_request, **changes}, self.policy)

    def test_budget_can_only_be_shortened(self):
        for value, expected in (("10", 10), ("1", 5), ("999", 120), ("x", 120)):
            with self.subTest(value=value), patch.dict(os.environ, {"QA_PROBE_BUDGET_SECONDS": value}):
                self.assertEqual(probe_service.probe_budget(), expected)

    def test_ssh_offered_kex_crlf(self):
        out = SSH_OUTPUT + "peer server KEXINIT proposal\r\ndebug2: KEX algorithms: curve25519-sha256, sntrup761x25519-sha512@openssh.com\r\n"
        with patch("scanner.run", return_value=command(out)):
            report = execute(self.ssh_request, self.policy)
        self.assertEqual(report["port"], 22)
        self.assertEqual(report["result"]["server_offered_kex"], ["curve25519-sha256", "sntrup761x25519-sha512@openssh.com"])

    def test_constants_match_scanner(self):
        self.assertEqual(probe_ipc.TLS_GROUPS, scanner.GROUPS)
        self.assertEqual(probe_ipc.REPORT_VERSION, scanner.VERSION)
        self.assertEqual(len({probe_ipc.PROBE_UID, probe_ipc.WORKER_UID, 65534}), 3)


class ResponseValidationTests(Fixtures):
    def check(self, request, response):
        return validate_response(request, response, policy=self.policy, address_class="global")

    def test_valid_tls_and_ssh_reports(self):
        for request in (self.request, self.ssh_request):
            with self.subTest(mode=request["mode"]):
                report = self.check(request, self.response(request))
                self.assertEqual(set(report), {"version", "timestamp", "mode", "target", "port", "execution_context", "network_policy", "result"})

    def test_report_shape_matches_standalone_scanner_evidence(self):
        # Evidence biçimi korunur: probe report'u scanner.py CLI çıktısıyla aynı üst seviye anahtarlara sahiptir
        report = self.report(self.request)
        self.assertEqual(list(report), ["version", "timestamp", "mode", "target", "port", "execution_context", "network_policy", "result"])

    def mutations(self):
        def m(path, value=None, delete=False):
            def apply(r):
                node = r
                for key in path[:-1]:
                    node = node[key]
                if delete:
                    del node[path[-1]]
                else:
                    node[path[-1]] = value
            return apply
        return {
            "job id": m(["job_id"], 2), "job id bool": m(["job_id"], True),
            "context port": m(["context", "port"], 444), "context ip": m(["context", "ip"], "9.9.9.10"),
            "context sni": m(["context", "server_name"], "other.example"), "context policy": m(["context", "policy_sha256"], "b" * 64),
            "context allow_private int": m(["context", "allow_private"], 0), "context extra": m(["context", "extra"], 1),
            "extra top-level key": m(["extra"], 1), "missing report": m(["report"], delete=True),
            "report version": m(["report", "version"], "0.3.0"), "report mode": m(["report", "mode"], "ssh"),
            "report port": m(["report", "port"], 444), "report port bool": m(["report", "port"], True), "report port missing": m(["report", "port"], delete=True),
            "report target": m(["report", "target"], "9.9.9.10"), "naive timestamp": m(["report", "timestamp"], "2026-01-01T00:00:00"),
            "bad timestamp": m(["report", "timestamp"], "yesterday"), "standalone": m(["report", "execution_context"], "standalone"),
            "policy digest": m(["report", "network_policy", "sha256"], "b" * 64),
            "kernel claim": m(["report", "network_policy", "kernel_enforcement"], "verified"),
            "address class": m(["report", "network_policy", "address_class"], "private"),
            "private approval": m(["report", "network_policy", "private_approved"], True),
            "extra result key": m(["report", "result", "extra"], 1),
            "sni changed": m(["report", "result", "sni", "server_name"], "other.example"),
            "group order": m(["report", "result", "groups", 0, "requested_group"], "X25519"),
            "group status": m(["report", "result", "groups", 0, "status"], "great"),
            "verified list": m(["report", "result", "verified_hybrid_groups"], []),
            "readiness": m(["report", "result", "readiness", "hybrid_kex"], "not_observed"),
            "evidence exit type": m(["report", "result", "baseline", "evidence", "exit"], "0"),
            "evidence output type": m(["report", "result", "baseline", "evidence", "output"], 1),
            "trust bool": m(["report", "result", "certificate", "trust_verified"], 1),
        }

    def test_tls_mutations_fail_closed(self):
        valid = self.response(self.request)
        for name, mutate in self.mutations().items():
            response = copy.deepcopy(valid)
            mutate(response)
            with self.subTest(mutation=name), self.assertRaises(ProbeResponseError):
                self.check(self.request, response)

    def test_ssh_mutations_fail_closed(self):
        valid = self.response(self.ssh_request)
        for name, (key, value) in {"status": ("status", "secure"), "host key status": ("host_key_status", "ok"),
                                   "verified without match": ("host_key_status", "mismatch"),
                                   "auth type": ("user_authenticated", "no"), "offered type": ("server_offered_kex", "x"),
                                   "missing evidence": ("evidence", None)}.items():
            response = copy.deepcopy(valid)
            response["report"]["result"][key] = value
            with self.subTest(mutation=name), self.assertRaises(ProbeResponseError):
                self.check(self.ssh_request, response)
        response = copy.deepcopy(valid)
        response["context"]["ssh_host_key_sha256"] = "SHA256:" + "A" * 43
        with self.assertRaises(ProbeResponseError):
            self.check(self.ssh_request, response)

    def test_error_codes(self):
        with self.assertRaises(ProbeError) as ctx:
            self.check(self.request, {"job_id": 1, "error": "replayed_job"})
        self.assertEqual(ctx.exception.code, "replayed_job")
        for bad in ({"job_id": 1, "error": "anything else"}, {"job_id": 1, "error": 1}, {"job_id": 2, "error": "replayed_job"},
                    {"job_id": 1, "error": "replayed_job", "report": {}}, [], None):
            with self.subTest(response=bad), self.assertRaises(ProbeResponseError):
                self.check(self.request, bad)


class ReplayJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.path = os.path.join(self.tmp.name, "replay.journal")

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_and_restart(self):
        journal = ReplayJournal(self.path)
        journal.claim(5)
        with self.assertRaises(RequestRejected) as ctx:
            journal.claim(5)
        self.assertEqual(ctx.exception.code, "replayed_job")
        # Servis yeniden başlatıldı: kayıt kalıcıdır, yeni job ID'leri engellenmez
        restarted = ReplayJournal(self.path)
        with self.assertRaises(RequestRejected):
            restarted.claim(5)
        restarted.claim(6)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"5\n6\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_capacity_fails_closed(self):
        journal = ReplayJournal(self.path, capacity=2)
        journal.claim(1); journal.claim(2)
        with self.assertRaises(RequestRejected) as ctx:
            journal.claim(3)
        self.assertEqual(ctx.exception.code, "replay_capacity")

    def test_corrupt_journal_prevents_start(self):
        for data in (b"1\n2", b"1\nx\n", b"01\n", b"-1\n", b"9223372036854775808\n", b"1 \n"):
            with self.subTest(data=data):
                with open(self.path, "wb") as f:
                    f.write(data)
                os.chmod(self.path, 0o600)
                with self.assertRaises(ValueError):
                    ReplayJournal(self.path)

    def test_unsafe_locations_prevent_start(self):
        os.chmod(self.tmp.name, 0o750)
        with self.assertRaises(PermissionError):
            ReplayJournal(self.path)
        os.chmod(self.tmp.name, 0o700)
        os.symlink("/tmp/elsewhere", self.path)
        with self.assertRaises(OSError):
            ReplayJournal(self.path)


class SocketPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "qa-probe")
        os.mkdir(self.dir, 0o750)
        os.chmod(self.dir, 0o750)
        self.path = os.path.join(self.dir, "probe.sock")
        self.gid = patch("probe_service.SOCKET_GID", os.getgid())
        self.gid.start()

    def tearDown(self):
        self.gid.stop()
        self.tmp.cleanup()

    def bind_stale(self):
        s = socket.socket(socket.AF_UNIX)
        s.bind(self.path)
        s.close()

    def test_stale_own_socket_is_replaced(self):
        self.bind_stale()
        prepare_socket(self.path)
        self.assertFalse(os.path.exists(self.path))

    def test_symlink_or_file_is_refused(self):
        os.symlink("/tmp/target", self.path)
        with self.assertRaises(PermissionError):
            prepare_socket(self.path)
        self.assertTrue(os.path.islink(self.path))
        os.unlink(self.path)
        open(self.path, "w").close()
        with self.assertRaises(PermissionError):
            prepare_socket(self.path)

    def test_directory_mode_is_enforced(self):
        for mode in (0o770, 0o755, 0o700):
            os.chmod(self.dir, mode)
            with self.subTest(mode=oct(mode)), self.assertRaises(PermissionError):
                prepare_socket(self.path)

    def test_worker_side_path_checks(self):
        self.bind_stale()
        check_socket_path(self.path, os.getuid())
        with self.assertRaises(PermissionError):
            check_socket_path(self.path, os.getuid() + 1)
        os.chmod(self.dir, 0o770)
        with self.assertRaises(PermissionError):
            check_socket_path(self.path, os.getuid())
        os.chmod(self.dir, 0o750)
        os.unlink(self.path)
        os.symlink("/tmp/x", self.path)
        with self.assertRaises(PermissionError):
            check_socket_path(self.path, os.getuid())


class HandleTests(Fixtures):
    def setUp(self):
        super().setUp()
        # Çekirdek kapısı ayrı test edilir (tests/test_egress.py KernelGateTests); burada protokol test edilir
        self.gate = patch.dict(os.environ, {"QA_PROBE_KERNEL_GATE": "fixture-disabled"})
        self.gate.start()
        self.addCleanup(self.gate.stop)
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.policy_path = os.path.join(self.tmp.name, "policy.json")
        with open(self.policy_path, "w") as f:
            json.dump({"schema": "qa-network-policy-1", "protected_networks": [{"network": "172.30.0.0/16", "label": "fixture"}]}, f)
        self.policy = probe_service.load_policy(self.policy_path)
        self.request["policy_sha256"] = self.policy.sha256
        self.journal = ReplayJournal(os.path.join(self.tmp.name, "replay.journal"))

    def tearDown(self):
        self.tmp.cleanup()

    def exchange(self, raw=None, request=None, peer=None):
        a, b = socket.socketpair()
        with a, b:
            if raw is not None:
                a.sendall(raw)
            elif request is not None:
                send(a, request, 16384, time.monotonic() + 1)
            with patch("scanner.run", return_value=command(OK_OUTPUT)):
                outcome = handle(b, self.policy_path, self.journal, expected_peer=os.getuid() if peer is None else peer)
            b.shutdown(socket.SHUT_WR)
            try:
                reply = receive(a, 8 * 1024 * 1024, time.monotonic() + 1)
            except ValueError:
                reply = None
        return outcome, reply

    def test_valid_request_round_trip(self):
        outcome, reply = self.exchange(request=self.request)
        self.assertEqual(outcome, "ok")
        report = validate_response(self.request, reply, policy=self.policy, address_class="global")
        self.assertEqual(report["target"], "9.9.9.9")

    def test_disconnect_cancels_live_probe_subprocess(self):
        marker = os.path.join(self.tmp.name, "started")
        code = "import os,time; open(" + repr(marker) + ", 'w').write(str(os.getpid())); time.sleep(30)"
        a, b = socket.socketpair()
        outcomes = []
        def serve():
            with b:
                outcomes.append(handle(b, self.policy_path, self.journal, expected_peer=os.getuid()))
        with patch("scanner.tls_client_args", return_value=([sys.executable, "-c", code], None)):
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                send(a, self.request, 16384, time.monotonic()+2)
                end = time.monotonic()+5
                while not os.path.exists(marker) and time.monotonic()<end:
                    time.sleep(.02)
                with open(marker) as f:
                    pid = int(f.read())
                start = time.monotonic()
                a.close()
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertLess(time.monotonic()-start, 3)
                self.assertEqual(outcomes, ["probe_internal"])
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
            finally:
                a.close()
                thread.join(5)

    def test_duplicate_request(self):
        self.assertEqual(self.exchange(request=self.request)[0], "ok")
        outcome, reply = self.exchange(request=self.request)
        self.assertEqual((outcome, reply), ("replayed_job", {"job_id": 1, "error": "replayed_job"}))
        self.assertEqual(self.exchange(request={**self.request, "job_id": 2})[0], "ok")

    def test_bad_frames(self):
        frame = lambda data: struct.pack("!I", len(data)) + data
        for name, raw in {"duplicate key": frame(b'{"job_id":1,"job_id":2}'), "invalid utf-8": frame(b'\xff\xfe'),
                          "truncated json": frame(b'{'), "nan": frame(b'{"job_id":NaN}'),
                          "oversized length": struct.pack("!I", 16385), "zero length": struct.pack("!I", 0),
                          "truncated frame": struct.pack("!I", 10) + b"{}"}.items():
            with self.subTest(frame=name):
                outcome, reply = self.exchange(raw=raw)
                self.assertEqual(outcome, "invalid_frame")
                self.assertEqual(reply, {"job_id": None, "error": "invalid_frame"})

    def test_rejections_send_fixed_codes(self):
        cases = {"policy_mismatch": {**self.request, "policy_sha256": "b" * 64},
                 "target_denied": {**self.request, "ip": "172.30.0.5"},
                 "invalid_request": {**self.request, "port": "443"}}
        for code, request in cases.items():
            with self.subTest(code=code):
                outcome, reply = self.exchange(request=request)
                self.assertEqual(outcome, code)
                self.assertEqual(reply["error"], code)
        # Reddedilen istekler job ID'yi yakmaz
        self.assertEqual(self.exchange(request=self.request)[0], "ok")

    def test_unauthorized_peer_gets_nothing(self):
        outcome, reply = self.exchange(request=self.request, peer=os.getuid() + 1)
        self.assertEqual((outcome, reply), ("unauthorized_peer", None))
        self.assertNotIn(1, self.journal.seen)

    def test_request_from_departed_worker_is_not_executed(self):
        # Worker kuyrukta beklerken timeout'a uğradı ve bağlantıyı kapattı: istek tamponda kalmıştır
        a, b = socket.socketpair()
        with b:
            send(a, self.request, 16384, time.monotonic() + 1)
            a.close()
            with patch("probe_service.execute") as run:
                outcome = handle(b, self.policy_path, self.journal, expected_peer=os.getuid())
        self.assertEqual(outcome, "peer_gone")
        run.assert_not_called()
        self.assertNotIn(1, self.journal.seen)

    def test_kernel_gate_rejects_before_burning_job_id(self):
        with patch.dict(os.environ, {"QA_PROBE_KERNEL_GATE": "required"}):
            outcome, reply = self.exchange(request=self.request)
        self.assertEqual((outcome, reply["error"]), ("kernel_gate", "kernel_gate"))
        self.assertNotIn(1, self.journal.seen)

    def test_policy_unavailable(self):
        os.unlink(self.policy_path)
        self.assertEqual(self.exchange(request=self.request)[0], "policy_unavailable")


class ClientTests(Fixtures):
    """request_probe: gerçek Unix socket üzerinden sahte probe sunucusuna karşı."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "qa-probe")
        os.mkdir(self.dir)
        os.chmod(self.dir, 0o750)
        self.path = os.path.join(self.dir, "probe.sock")
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(self.path)
        self.server.listen(1)

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def serve(self, reply):
        def run():
            conn, _ = self.server.accept()
            with conn:
                try:
                    receive(conn, 16384, time.monotonic() + 2)
                    reply(conn)
                except OSError:
                    pass
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def call(self, timeout=2):
        return request_probe(self.request, policy=self.policy, address_class="global", path=self.path,
                             timeout=timeout, probe_uid=os.getuid())

    def test_valid_response(self):
        good = self.response(self.request)
        self.serve(lambda c: c.sendall(struct.pack("!I", len(json.dumps(good))) + json.dumps(good).encode()))
        self.assertEqual(self.call()["target"], "9.9.9.9")

    def test_oversized_response(self):
        self.serve(lambda c: c.sendall(struct.pack("!I", 8 * 1024 * 1024 + 1)))
        with self.assertRaises(ValueError):
            self.call()

    def test_malformed_and_duplicate_key_response(self):
        for data in (b'{"job_id":1,"job_id":1,"error":"replayed_job"}', b'\xff', b'[1,2'):
            with self.subTest(data=data):
                self.serve(lambda c: c.sendall(struct.pack("!I", len(data)) + data))
                with self.assertRaises(ValueError):
                    self.call()

    def test_timeout_when_probe_hangs(self):
        self.serve(lambda c: time.sleep(3))
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.call(timeout=0.5)
        self.assertLess(time.monotonic() - start, 2)

    def test_unexpected_probe_owner_rejected_before_connect(self):
        # Dizin ve socket bu sürece ait; beklenen probe UID'si farklıysa bağlanmadan reddedilir.
        # Farklı UID'li gerçek peer (SO_PEERCRED) senaryosu container entegrasyon testindedir.
        with self.assertRaises(PermissionError):
            request_probe(self.request, policy=self.policy, address_class="global", path=self.path,
                          timeout=1, probe_uid=os.getuid() + 1)

    def test_extra_request_field_rejected_before_connect(self):
        with self.assertRaises(ValueError):
            request_probe({**self.request, "path": "/bin/sh"}, policy=self.policy, address_class="global",
                          path=self.path, timeout=1, probe_uid=os.getuid())


class DeadlineTests(unittest.TestCase):
    def test_expired_deadline_does_not_start_commands(self):
        with patch("scanner.run_bounded") as run:
            result = scanner.run(["openssl", "version"], deadline=time.monotonic() - 1)
        run.assert_not_called()
        self.assertEqual(result["output"], "probe deadline exceeded")

    def test_timeout_is_capped_by_deadline(self):
        with patch("scanner.run_bounded", side_effect=lambda *a, **k: (_ for _ in ()).throw(OSError("x"))) as run:
            scanner.run(["openssl", "version"], timeout=12, deadline=time.monotonic() + 2)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 2)

    def test_tls_scan_respects_shared_deadline(self):
        calls = []
        def fake(args, *, timeout, max_bytes, input=None, env=None, cwd=None, cancel=None):
            calls.append(timeout)
            time.sleep(0.2)
            raise OSError("no fixture")
        with patch("scanner.run_bounded", side_effect=fake):
            start = time.monotonic()
            result = scanner.tls_scan("9.9.9.9", 443, deadline=time.monotonic() + 0.5)
        # Süre dolduktan sonra yeni komut başlatılmaz; toplam süre deadline ile sınırlıdır
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertLess(len(calls), 9)
        self.assertEqual(result["certificate"]["verification"]["output"], "probe deadline exceeded")


if __name__ == "__main__":
    unittest.main()
