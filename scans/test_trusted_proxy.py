from django.test import SimpleTestCase, RequestFactory, override_settings
from django.http import HttpResponse
from quantumweb.security import TrustedProxyHeaders, client_ip

@override_settings(QA_HTTPS=True, QA_TRUSTED_PROXY_IPS=frozenset({'10.250.11.2'}), SECURE_PROXY_SSL_HEADER=('HTTP_X_FORWARDED_PROTO', 'https'))
class TrustedProxyTests(SimpleTestCase):
    def request(self, peer, forwarded, proto='https'):
        r = RequestFactory().get('/', REMOTE_ADDR=peer, HTTP_X_FORWARDED_FOR=forwarded, HTTP_X_FORWARDED_PROTO=proto, HTTP_FORWARDED='for=evil', HTTP_X_REAL_IP='evil')
        response = TrustedProxyHeaders(lambda req: HttpResponse())(r)
        return r, response

    def test_untrusted_peer(self):
        r, response = self.request('10.250.10.5', '192.0.2.5')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(client_ip(r), '10.250.10.5')
        self.assertFalse(r.is_secure())
        self.assertNotIn('HTTP_FORWARDED', r.META)
        self.assertNotIn('HTTP_X_REAL_IP', r.META)

    def test_trusted_peer(self):
        for ip in ('192.0.2.5', '2001:db8::5'):
            r, response = self.request('10.250.11.2', ip)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(client_ip(r), ip)
            self.assertTrue(r.is_secure())

    def test_invalid_forwarding(self):
        for ip, proto in [('192.0.2.1, 192.0.2.2','https'), ('bad','https'), ('fe80::1%eth0','https'), ('192.0.2.1','https,http'), ('192.0.2.1','http')]:
            with self.subTest(ip=ip, proto=proto):
                r, response = self.request('10.250.11.2', ip, proto)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(r.is_secure())

    @override_settings(QA_HTTPS=False)
    def test_http_mode(self):
        r, response = self.request('10.250.11.2', '192.0.2.5')
        self.assertEqual(client_ip(r), '10.250.11.2')
        self.assertFalse(r.is_secure())
