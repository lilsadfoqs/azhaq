import json
import tempfile
import unittest
from pathlib import Path

import measurements
import record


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


class Record(unittest.TestCase):
    def folder(self, rows):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, row in rows.items():
            (root / name).mkdir()
            (root / name / "counts.json").write_text(json.dumps(row), encoding="utf-8")
        return root

    def test_a_range_run_names_its_sample_and_side(self):
        row = {"kind": "estate", "commit": "abc", "started": 1766534400, "seconds": 9}
        got = record.record("e1", self.folder({"s1-azhaq": row, "s1-stack": dict(row, started=1766534500)}), 7, lambda c: "v1-" + c)
        self.assertEqual((got["tag"], got["run"], got["commit"], got["version"], got["date"]),
                         ("e1", 7, "abc", "v1-abc", "2025-12-24T00:00:00Z"))
        self.assertEqual(got["samples"], [{"kind": "estate", "sample": "s1", "side": side, "seconds": 9} for side in ("azhaq", "stack")])

    def test_two_commits_or_groups_are_not_one_record(self):
        row = {"kind": "sites", "commit": "abc", "started": 1}
        for other in (dict(row, commit="abd"), dict(row, kind="passive")):
            with self.assertRaises(SystemExit):
                record.record("s1", self.folder({"a": row, "b": other}), 7, str)

    def test_a_site_record_holds_no_host(self):
        row = {"kind": "sites", "commit": "abc", "started": 1, "tools": {}}
        got = record.record("s1", self.folder({"www.example.com": row}), 7, str)
        self.assertNotIn("example.com", json.dumps(got))
