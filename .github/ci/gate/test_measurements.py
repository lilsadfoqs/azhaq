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

    def test_connections_are_a_total_only_when_each_sample_has_them(self):
        data = {"confirmed": 3, "seconds": 2, "peak_mb": 5, "requests": 9}
        self.assertEqual(measurements.totals([data, dict(data, tcp_connections=8)], "confirmed"), (6, 4, 5, None))
        self.assertEqual(measurements.totals([dict(data, tcp_connections=8)] * 2, "confirmed")[-1], 16)

    def test_a_peak_not_measured_is_no_peak(self):
        data = {"confirmed": 3, "seconds": 2, "peak_mb": 5}
        self.assertEqual(measurements.totals([data, {"confirmed": 1, "seconds": 1}], "confirmed"), (4, 3, None, None))
