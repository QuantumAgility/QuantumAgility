"""Compose kaynak sınırları: exec tabanlı healthcheck'i olan servislerde pids_limit yeterli olmalı.

Lab bulgusu (qa-fwlab-01, T25): probe-net `pids_limit: 8` ile `docker exec` (healthcheck dahil) runc init
iş parçacıkları yüzünden aralıklı olarak "procReady not received" ile başarısız oldu (pids.events max=40,
60 exec'te 2 hata; tepe kullanım 14). Sınır fork bombasını sınırlamak içindir, exec'i değil.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIN_PIDS_WITH_EXEC = 32


def services(path):
    """PyYAML olmadan: `services:` altındaki iki boşluk girintili blokları ayırır."""
    out, current, inside = {}, None, False
    with open(path) as f:
        for line in f:
            if re.match(r"^\S", line):
                inside = line.startswith("services:")
                current = None
                continue
            m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
            if inside and m:
                current = m.group(1)
                out[current] = []
            elif inside and current:
                out[current].append(line)
    return out


class PidsLimitTests(unittest.TestCase):
    def test_exec_healthchecks_have_room_for_runc(self):
        found = 0
        for name, lines in services(os.path.join(ROOT, "compose.selfhost.yaml")).items():
            text = "".join(lines)
            limit = re.search(r"^    pids_limit:\s*(\d+)", text, re.M)
            if re.search(r"^    healthcheck:", text, re.M) and limit:
                found += 1
                with self.subTest(service=name):
                    self.assertGreaterEqual(int(limit.group(1)), MIN_PIDS_WITH_EXEC)
        self.assertGreaterEqual(found, 2)   # probe-net ve probe gerçekten kontrol edildi

    def test_parser_sees_probe_net(self):
        svc = services(os.path.join(ROOT, "compose.selfhost.yaml"))
        self.assertIn("probe-net", svc)
        self.assertIn("probe", svc)


if __name__ == "__main__":
    unittest.main()
