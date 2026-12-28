import threading
import unittest
from unittest.mock import patch

from monitor import Monitor

DOMAINS = [
    dict(
        id=i,
        domain_name=f"{i}.test",
        target_type="dns",
        target_value=None,
        port=443,
        proxy=None,
    )
    for i in range(4)
]


class MonitorTests(unittest.TestCase):
    def test_concurrency_timeout_and_cache(self):
        release = threading.Event()
        started = threading.Barrier(3, timeout=3)

        def check(name, *args):
            if name in ("0.test", "1.test"):
                started.wait()
            release.wait(3)
            return dict(success=True, status="valid", name=name)

        pool = Monitor(workers=2, timeout=0)
        self.addCleanup(pool.close)
        with patch("monitor.check_cert_expiry", side_effect=check) as probe:
            pending = pool.check(DOMAINS)
            started.wait()
            self.assertEqual(probe.call_count, 2)
            self.assertTrue(all(row["status"] == "unknown" for row in pending))
            self.assertEqual(pool.check(DOMAINS), pending)
            release.set()
            pool.timeout = 3
            complete = pool.check(DOMAINS)
            self.assertEqual(
                [r["name"] for r in complete], [d["domain_name"] for d in DOMAINS]
            )
            self.assertEqual(pool.check(DOMAINS), complete)
            self.assertEqual(probe.call_count, 4)
            pool.ttl = 0
            pool.check(DOMAINS[-1:])
            self.assertEqual(probe.call_count, 5)

    def test_new_config_does_not_reuse_previous_result(self):
        pool = Monitor()
        self.addCleanup(pool.close)
        with patch(
            "monitor.check_cert_expiry", return_value=dict(success=True, status="valid")
        ) as probe:
            pool.check([DOMAINS[0]])
            pool.check([dict(DOMAINS[0], port=8443)])
            self.assertEqual(probe.call_count, 2)
