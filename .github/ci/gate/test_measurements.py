import unittest

import measurements


class Claims(unittest.TestCase):
    def test_missing_ambiguous_or_failed_check_drops_claim(self):
        check = {"name": "[default] " + measurements.CHECKS["naabu"][0], "pass": True}
        for checks, expected in (([check], "naabu"), ([], ""), ([check, check], ""),
                                 ([dict(check, **{"pass": False})], "")):
            names, rows, claims = measurements.fit({"commit": "abc", "checks": checks}, "bench.json")
            self.assertEqual(names, expected)
            self.assertEqual(bool(claims), bool(expected))
            self.assertEqual("naabu" in str(rows), bool(expected))

    def test_missing_requests_are_not_connections(self):
        data = {"confirmed": 3, "seconds": 2, "peak_mb": 5, "tcp_connections": 8}
        self.assertEqual(measurements.totals([data, dict(data, requests=2)], "confirmed"), (6, 4, 5, None))
        self.assertEqual(measurements.totals([dict(data, requests=12)], "confirmed")[-1], 12)
