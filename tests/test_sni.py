"""SNI doğrulama, scanner argümanları ve wire seviyesinde server_name uzantısı testleri."""
import shutil
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from sni import MAX_LABEL, MAX_NAME, SNIError, normalize_server_name
from scanner import tls_client_args, validate_target

ROOT = Path(__file__).resolve().parent.parent


class NormalizeServerNameTests(unittest.TestCase):
    def test_valid_hostnames_and_subdomains(self):
        for name in ("example.com", "a.b.c.example.co.uk", "localhost", "x1-y2.example", "a" * MAX_LABEL + ".example"):
            with self.subTest(name=name):
                self.assertEqual(normalize_server_name(name), name)

    def test_case_normalization(self):
        self.assertEqual(normalize_server_name("Fixture.EXAMPLE"), "fixture.example")
        self.assertEqual(normalize_server_name("XN--BCHER-KVA.example"), "xn--bcher-kva.example")

    def test_not_specified(self):
        self.assertIsNone(normalize_server_name(None))
        self.assertIsNone(normalize_server_name(""))

    def test_label_length(self):
        with self.assertRaisesRegex(SNIError, "label exceeds"):
            normalize_server_name("a" * (MAX_LABEL + 1) + ".example")

    def test_total_length(self):
        # 4 x 63 + 3 nokta = 255 > 253
        name = ".".join(["a" * MAX_LABEL] * 4)
        with self.assertRaisesRegex(SNIError, "exceeds 253"):
            normalize_server_name(name)
        ok = ".".join(["a" * MAX_LABEL] * 3 + ["a" * 61])
        self.assertEqual(len(ok), MAX_NAME)
        self.assertEqual(normalize_server_name(ok), ok)

    def test_ip_literals(self):
        for name in ("192.0.2.10", "127.0.0.1", "::1", "2001:db8::1", "::ffff:192.0.2.1"):
            with self.subTest(name=name), self.assertRaisesRegex(SNIError, "IP literal"):
                normalize_server_name(name)
        # IP benzeri, ipaddress'in kabul etmediği biçimler de reddedilir
        for name in ("[::1]", "999.1.1.1", "1.2.3", "10.0.0.256", "0x7f.0.0.1.1"):
            with self.subTest(name=name), self.assertRaises(SNIError):
                normalize_server_name(name)

    def test_leading_or_trailing_hyphen(self):
        for name in ("-example.com", "example-.com", "a.-b.com", "a.b-"):
            with self.subTest(name=name), self.assertRaisesRegex(SNIError, "hyphen"):
                normalize_server_name(name)

    def test_empty_labels(self):
        for name in (".example.com", "example..com", "example.com.", "."):
            with self.subTest(name=name), self.assertRaisesRegex(SNIError, "empty DNS label"):
                normalize_server_name(name)

    def test_whitespace_newline_and_null(self):
        for name in ("example.com\n", "\nexample.com", "exa mple.com", " example.com", "example.com\t", "example.com\x00", "ex\x00ample.com", "example.com\r\n"):
            with self.subTest(name=repr(name)), self.assertRaises(SNIError):
                normalize_server_name(name)

    def test_option_like_inputs(self):
        for name in ("-proxy", "--servername", "-connect=evil:443", "-noservername", "-", "--"):
            with self.subTest(name=name), self.assertRaises(SNIError):
                normalize_server_name(name)

    def test_other_disallowed_characters(self):
        for name in ("exa_mple.com", "example.com:443", "user@example.com", "example.com/path", "*.example.com", "bücher.de"):
            with self.subTest(name=name), self.assertRaises(SNIError):
                normalize_server_name(name)

    def test_idna_a_labels(self):
        self.assertEqual(normalize_server_name("xn--bcher-kva.de"), "xn--bcher-kva.de")
        self.assertEqual(normalize_server_name("www.xn--mnchen-3ya.de"), "www.xn--mnchen-3ya.de")
        # Geçersiz Punycode
        for name in ("xn--a.example", "xn--zz.example"):
            with self.subTest(name=name), self.assertRaisesRegex(SNIError, "A-label"):
                normalize_server_name(name)
        # "xn--" tek başına tire ile bittiği için daha önceki kuralda reddedilir
        with self.assertRaisesRegex(SNIError, "hyphen"):
            normalize_server_name("xn--.example")

    def test_non_string(self):
        for value in (b"example.com", 1, ["example.com"]):
            with self.subTest(value=value), self.assertRaises(SNIError):
                normalize_server_name(value)


class ScannerArgumentTests(unittest.TestCase):
    def test_no_sni_never_sends_target_ip(self):
        args, sni = tls_client_args("192.0.2.10", 443)
        self.assertIsNone(sni)
        self.assertIn("-noservername", args)
        self.assertNotIn("-servername", args)
        self.assertNotIn("192.0.2.10", [a for a in args if not a.startswith("192.0.2.10:")])

    def test_explicit_sni_is_normalized(self):
        args, sni = tls_client_args("192.0.2.10", 443, "Fixture.Example")
        self.assertEqual(sni, "fixture.example")
        self.assertEqual(args[args.index("-servername") + 1], "fixture.example")
        self.assertNotIn("-noservername", args)

    def test_invalid_sni_rejected_before_subprocess(self):
        for name in ("-proxy", "192.0.2.10", "a\nb"):
            with self.subTest(name=repr(name)), self.assertRaises(SNIError):
                tls_client_args("192.0.2.10", 443, name)

    def test_validate_target(self):
        self.assertEqual(validate_target("192.0.2.10"), "192.0.2.10")
        self.assertEqual(validate_target("Localhost"), "localhost")
        for value in ("-proxy", "192.0.2.10\n", "host name", ""):
            with self.subTest(value=repr(value)), self.assertRaises(SNIError):
                validate_target(value)

    def test_cli_rejects_option_like_and_ip_server_name(self):
        for value in ("--server-name=-proxy", "--server-name=192.0.2.10", "--server-name=a\nb", "--target=-x"):
            with self.subTest(value=repr(value)):
                p = subprocess.run([sys.executable, str(ROOT / "scanner.py"), "tls", "--target", "192.0.2.10", value],
                                   capture_output=True, text=True, timeout=20, cwd=ROOT)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("invalid target/name", p.stderr)


def client_hello_server_name(args, timeout=10):
    """s_client'ı yerel bir yakalama soketine bağlar ve ClientHello'daki SNI'ı döndürür."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(timeout)
    port = srv.getsockname()[1]
    captured = bytearray()

    def accept():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(timeout)
            try:
                while len(captured) < 5 or len(captured) < 5 + int.from_bytes(captured[3:5], "big"):
                    data = conn.recv(65536)
                    if not data:
                        break
                    captured.extend(data)
            except OSError:
                pass

    thread = threading.Thread(target=accept)
    thread.start()
    connect = args.index("-connect")
    argv = args[:connect + 1] + [f"127.0.0.1:{port}"] + args[connect + 2:] + ["-tls1_3"]
    subprocess.run(argv, input=b"", capture_output=True, timeout=timeout)
    thread.join(timeout)
    srv.close()
    data = bytes(captured)
    if len(data) < 9 or data[0] != 22 or data[5] != 1:
        raise AssertionError("no ClientHello captured")
    body = data[9:]
    i = 2 + 32
    i += 1 + body[i]                                   # session id
    i += 2 + int.from_bytes(body[i:i + 2], "big")      # cipher suites
    i += 1 + body[i]                                   # compression
    end = i + 2 + int.from_bytes(body[i:i + 2], "big")
    i += 2
    while i < end:
        kind = int.from_bytes(body[i:i + 2], "big")
        size = int.from_bytes(body[i + 2:i + 4], "big")
        if kind == 0:
            # server_name_list: 2 bayt uzunluk, 1 bayt tip (host_name=0), 2 bayt ad uzunluğu
            ext = body[i + 4:i + 4 + size]
            if ext[2] != 0:
                raise AssertionError("unexpected server name type")
            return ext[5:5 + int.from_bytes(ext[3:5], "big")].decode("ascii")
        i += 4 + size
    return None


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL gerekli")
class WireServerNameTests(unittest.TestCase):
    def test_no_server_name_extension_without_sni(self):
        args, _ = tls_client_args("192.0.2.10", 443)
        self.assertIsNone(client_hello_server_name(args))

    def test_explicit_sni_on_wire_is_lowercase(self):
        args, _ = tls_client_args("192.0.2.10", 443, "Fixture.Example")
        self.assertEqual(client_hello_server_name(args), "fixture.example")

    def test_capture_detects_ip_sni(self):
        # Kontrol: yakalayıcı, eski davranıştaki IP literal SNI'ı gerçekten görebiliyor
        args = ["openssl", "s_client", "-connect", "192.0.2.10:443", "-servername", "127.0.0.1"]
        self.assertEqual(client_hello_server_name(args), "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
