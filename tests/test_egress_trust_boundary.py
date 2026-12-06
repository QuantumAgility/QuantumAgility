"""Egress güven sınırı kontrolü: probe-net DNS yapılandırması (T23 bulgusu) dahil, sentetik config ile."""
import copy
import unittest

from tools.check_egress_trust_boundary import check

GOOD = {"services": {
    "scanner": {"cap_drop": ["ALL"], "volumes": [
        {"type": "bind", "source": "/var/lib/quantumagility/egress/requests", "target": "/var/lib/quantumagility/egress/requests"},
        {"type": "bind", "source": "/var/lib/quantumagility/egress/acks", "target": "/a", "read_only": True}]},
    "probe": {"cap_drop": ["ALL"], "network_mode": "service:probe-net", "volumes": [
        {"type": "bind", "source": "/var/lib/quantumagility/egress-status", "target": "/s", "read_only": True}]},
    "probe-net": {"cap_drop": ["ALL"], "cap_add": ["NET_ADMIN"], "dns": ["192.0.2.1"]}}}


def with_(path, value):
    c = copy.deepcopy(GOOD)
    svc, key = path
    if value is None:
        c["services"][svc].pop(key, None)
    else:
        c["services"][svc][key] = value
    return c


class DnsUpstreamTests(unittest.TestCase):
    """Docker gömülü DNS'i, upstream host loopback'iyse (systemd-resolved) sorguyu host namespace'inden
    iletir ve host tablosunu atlar; upstream asla-açılmaz bir adres olmalıdır (sorgu probe namespace'inden çıkar)."""

    def test_expected_configuration_passes(self):
        self.assertEqual(check(GOOD), [])

    def test_missing_dns_is_flagged(self):
        self.assertTrue(any("dns" in p for p in check(with_(("probe-net", "dns"), None))))

    def test_real_resolver_is_flagged(self):
        for bad in (["1.1.1.1"], ["127.0.0.53"], ["192.0.2.1", "8.8.8.8"], [], "192.0.2.1", ["192.0.2.1/32"], ["::1"]):
            with self.subTest(bad=bad):
                self.assertTrue(any("dns" in p for p in check(with_(("probe-net", "dns"), bad))))

    def test_other_test_net_address_accepted(self):
        self.assertEqual(check(with_(("probe-net", "dns"), ["192.0.2.53"])), [])

    def test_probe_must_share_probe_net_namespace(self):
        self.assertTrue(any("network_mode" in p for p in check(with_(("probe", "network_mode"), None))))
        self.assertTrue(any("network_mode" in p for p in check(with_(("probe", "network_mode"), "bridge"))))


class ExistingBoundaryTests(unittest.TestCase):
    def test_worker_mounting_approvals_is_flagged(self):
        c = copy.deepcopy(GOOD)
        c["services"]["scanner"]["volumes"].append({"type": "bind", "source": "/etc/quantumagility", "target": "/x"})
        self.assertTrue(check(c))

    def test_net_admin_outside_probe_net_is_flagged(self):
        self.assertTrue(check(with_(("probe", "cap_add"), ["NET_ADMIN"])))


if __name__ == "__main__":
    unittest.main()
