import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from pathlib import Path

import report

HERE = os.path.dirname(os.path.abspath(__file__))


def bar(check="not_below_previous", bound="not below the previous release", frm="v0.31.0", **kw):
    b = {"id": "X1", "metric": "a metric", "source": "parity", "check": check, "bound": bound, "from": frm,
         "args": {"file": "summary.json", "metric": "precision"}}
    b.update(kw)
    return b


def compare(a, b, within, spread=0.01):
    row = {"a": a, "b": b, "diff": None if None in (a, b) else round(b - a, 3), "repeat_spread": spread,
           "within_repeat_spread": within}
    return lambda file: {"total": {"precision": row}}


def ctx(**kw):
    return report.Ctx(runs={"parity": "p-new", "parity_prev": "p-old", "repeat": "r1, r2", "bench": "bench-x"}, **kw)


class Results(unittest.TestCase):
    def test_pass(self):
        r = report.evaluate(bar(), ctx(compare=compare(0.4, 0.45, False)), "v0.31.0")
        self.assertEqual((r["result"], r["value"], r["bound"]), ("pass", "0.45", "not below 0.4"))

    def test_fail(self):
        r = report.evaluate(bar(), ctx(compare=compare(0.4, 0.3, False)), "v0.31.0")
        self.assertEqual(r["result"], "fail")

    def test_undecided_inside_the_repeat_spread(self):
        r = report.evaluate(bar(), ctx(compare=compare(0.4, 0.395, True)), "v0.31.0")
        self.assertEqual(r["result"], "undecided")

    def test_below_with_no_repeat_fails(self):
        r = report.evaluate(bar(), ctx(compare=compare(0.4, 0.395, None)), "v0.31.0")
        self.assertEqual(r["result"], "fail")

    def test_missing_value(self):
        r = report.evaluate(bar(), ctx(compare=compare(0.4, None, None)), "v0.31.0")
        self.assertEqual((r["result"], r["value"]), ("no value", None))
        r = report.evaluate(bar(), ctx(), "v0.31.0")  # no parity folders at all
        self.assertEqual(r["result"], "no value")

    def test_unmeasured_source_has_no_value(self):
        r = report.evaluate(bar("unmeasured", waits_for="no table"), ctx(), "v0.31.0")
        self.assertEqual((r["result"], r["detail"]), ("no value", "no table"))

    def test_no_bound_yet_fails_from_its_release_only(self):
        b = bar("unmeasured", bound=None, frm="v0.34.0")
        self.assertEqual(report.evaluate(b, ctx(), "v0.34.0")["result"], "no bound yet")
        later = report.evaluate(b, ctx(), "v0.33.0")
        self.assertEqual((later["result"], later["applies"]), ("later release", False))

    def test_exit_needs_every_applying_bar_to_pass(self):
        bars = {"bars": [bar(), bar(frm="v0.40.0", id="X2")]}
        c = ctx(compare=compare(0.4, 0.5, False))
        self.assertTrue(report.build(bars, c, "v0.31.0")["pass"])
        bars["bars"].append(bar(id="X3"))
        c = ctx(compare=compare(0.4, 0.395, True))
        rep = report.build(bars, c, "v0.31.0")
        self.assertFalse(rep["pass"])
        self.assertEqual(rep["counts"]["undecided"], 2)


class Kinds(unittest.TestCase):
    def kinds(self, la, ma, lb, mb, within):
        tot = {"kind k: leads": {"a": la, "b": lb, "within_repeat_spread": True},
               "kind k: matched": {"a": ma, "b": mb, "within_repeat_spread": within}}
        return lambda file: {"total": tot}

    def run_it(self, *a):
        b = bar("kinds_not_below", args={"file": "summary.json"})
        return report.evaluate(b, ctx(compare=self.kinds(*a)), "v0.33.0")["result"]

    def test_rate_held_or_raised(self):
        self.assertEqual(self.run_it(100, 10, 100, 10, True), "pass")
        self.assertEqual(self.run_it(100, 10, 200, 40, False), "pass")

    def test_rate_lower(self):
        self.assertEqual(self.run_it(100, 10, 100, 5, False), "fail")
        self.assertEqual(self.run_it(100, 10, 101, 10, True), "undecided")


class Bench(unittest.TestCase):
    def real_checks(self):
        # A list the size of a full bench record (227 checks), 6 of them failing.
        return [{"name": "[default] check %d on 127.0.0.1" % i, "pass": i % 37 != 5} for i in range(227)]

    def test_all_checks_on_a_full_size_check_list(self):
        checks = self.real_checks()
        self.assertGreater(len(checks), 200)
        r = report.evaluate(bar("bench_all", source="bench", frm="v0.30.0"), ctx(bench={"checks": checks}), "v0.34.0")
        failing = sum(not c["pass"] for c in checks)
        self.assertEqual(r["result"], "fail")
        self.assertEqual(r["value"], "%d of %d checks pass" % (len(checks) - failing, len(checks)))
        fixed = [dict(c, **{"pass": True}) for c in checks]
        r = report.evaluate(bar("bench_all", source="bench", frm="v0.30.0"), ctx(bench={"checks": fixed}), "v0.34.0")
        self.assertEqual(r["result"], "pass")

    def test_keep_flags_a_check_that_stopped_passing(self):
        before = self.real_checks()
        now = [dict(c) for c in before]
        b = bar("bench_keep", source="bench", frm="v0.30.0")
        c = ctx(bench={"checks": now}, bench_prev={"checks": before})
        self.assertEqual(report.evaluate(b, c, "v0.30.0")["result"], "pass")
        first = next(i for i, x in enumerate(now) if x["pass"])
        now[first]["pass"] = False
        self.assertEqual(report.evaluate(b, c, "v0.30.0")["result"], "fail")
        del now[first]  # a check that vanished counts as lost
        self.assertEqual(report.evaluate(b, c, "v0.30.0")["result"], "fail")

    def test_keep_without_a_previous_record_has_no_value(self):
        r = report.evaluate(bar("bench_keep", source="bench", frm="v0.30.0"), ctx(bench={"checks": []}), "v0.30.0")
        self.assertEqual(r["result"], "no value")


class Compete(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inputs = {}
        self.bars = {b["id"]: b for b in json.loads(Path(report.BARS).read_text(encoding="utf-8"))["bars"]}

    def add(self, name, group, data):
        root = self.inputs.setdefault(name, Path(self.tmp.name) / name)
        folder = root / group
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "counts.json").write_text(json.dumps(dict(data, commit="abc")), encoding="utf-8")

    def result(self, metric):
        groups = report.read_compete(self.inputs.items(), "abc")
        return report.evaluate(self.bars[metric], ctx(compete=groups), "v0.34.0")

    def test_first_measurements(self):
        history = Path(HERE).parents[2] / "bench" / "compete"
        for name in ("e0a", "e0b", "p0a"):
            for row in json.loads((history / (name + ".json")).read_text())["samples"]:
                group = "passive" if name == "p0a" else "estate/s%s-%s" % (row["sample"], row["side"])
                self.add(name, group, dict(row, started=0))
        # Synthetic overlaps for the archived s0 distribution. Old public
        # tables did not retain the intersections of reference route sets.
        for i, hits in enumerate([100, 95, 95, 94, 90, 87, 83, 76, 70, 50, 23, 0, 0]):
            self.add("s0", "sites/%d" % i, dict(kind="sites", matched_routes=hits, tools={},
                                              site_routes_confirmed=hits, reference_routes=100 if hits else 0))
        for metric, b in self.bars.items():
            if b["check"] == "compete" and metric != "T34-3":
                with self.subTest(metric=metric):
                    row = self.result(metric)
                    self.assertEqual(row["value"] or "-", b["g0"]["value"])
                    self.assertEqual(row["result"], b["g0"]["result"])
        with self.assertRaises(report.Missing):
            report.read_compete(self.inputs.items(), "wrong")

    def test_recorded_parameter_counts(self):
        # The archived g0 note says no reference data. The actual s0
        # annotations include two nonzero reference counts (1 and 6).
        path = Path(HERE).parents[2] / "bench/compete/s0.json"
        samples = json.loads(path.read_text())["samples"]
        for i, row in enumerate(samples):
            if not row["tools"]["arjun"]["params"]:
                self.add("s0", "sites/%d" % i, row)
        self.assertEqual(self.result("T34-3")["result"], "no value")
        for i, row in enumerate(samples):
            self.add("s0", "sites/%d" % i, row)
        self.assertEqual(self.result("T34-3")["value"], "2 of 2 sites")

    def test_no_reference_identifications(self):
        for n in (0, 52):
            self.add("e", "estate/s1-azhaq", dict(kind="estate", product=n, version=n))
            self.add("e", "estate/s1-stack", dict(kind="estate", product=0, version=0))
            for metric in ("T31-4a", "T31-4b"):
                self.assertEqual(self.result(metric)["result"], "no value")

    def test_unconfirmed_domain_is_not_a_pass(self):
        for count in (0, None):
            names = {name: dict(per_domain=[count]) for name in ("azhaq-subs", "subfinder")}
            for i in range(3):
                self.add(str(i), "passive", dict(kind="passive", domains=1, started=21600*i, names=names))
            self.assertEqual(self.result("T32-1")["result"], "no value")

    def test_each_domain_and_window(self):
        for i, n in enumerate([94, 95, 100]):
            names = {"subfinder": dict(confirmed=200, per_domain=[100, 100], max_peak_mb=10),
                     "azhaq-subs": dict(confirmed=n+200, per_domain=[n, 200], max_peak_mb=20)}
            self.add(str(i), "passive", dict(kind="passive", domains=2, started=21600*i, names=names))
        self.assertEqual(self.result("T32-1")["value"], "2 of 3 windows")
        self.assertEqual(self.result("T32-4")["result"], "pass")
        names["azhaq-subs"]["per_domain"] = [94, 206]
        self.add("2", "passive", dict(kind="passive", domains=2, started=43200, names=names))
        self.assertEqual(self.result("T32-1")["result"], "fail")
        self.add("2", "passive", dict(kind="passive", domains=2, started=43199, names=names))
        self.assertEqual(self.result("T32-1")["result"], "no value")

    def test_sites_and_unpaired_estate(self):
        self.add("e", "estate/s1-stack", dict(kind="estate", product=2))
        self.assertEqual(self.result("T31-4a")["result"], "no value")
        for i in (1, 2):
            tools = {"arjun": {"params": 2}, "azhaq-params": {"params": i}}
            self.add("s", "sites/%d" % i, dict(kind="sites", tools=tools, site_routes_confirmed=10,
                                              reference_routes=10, matched_routes=10))
        self.assertEqual(self.result("T34-1")["result"], "pass")
        self.assertEqual(self.result("T34-3")["result"], "fail")
        self.assertEqual(self.result("T34-3")["value"], "1 of 2 sites")


class Files(unittest.TestCase):
    def test_bars_file_is_well_formed(self):
        with open(report.BARS, encoding="utf-8") as fh:
            bars = json.load(fh)
        ids = [b["id"] for b in bars["bars"]]
        self.assertEqual(len(ids), len(set(ids)))
        for b in bars["bars"]:
            report.version(b["from"])
            self.assertIn(b["check"], report.CHECKS)
            self.assertIn("metric", b)
            self.assertIn("bound", b)

    def test_a_bench_folder_is_read_and_a_wrong_commit_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "2026-12-08T182034-17acc8b5.json"), "w") as fh:
                json.dump({"commit": "17acc8b5", "checks": [{"name": "n", "pass": True}]}, fh)
            with open(os.path.join(d, "usage.json"), "w") as fh:
                fh.write("{}")
            self.assertEqual(report.load_record(d)["commit"], "17acc8b5")
            self.assertEqual(report.load_record(d, "17acc8b5" + "0" * 32)["commit"], "17acc8b5")
            with self.assertRaises(report.Missing):
                report.load_record(d, "deadbeef" + "0" * 32)

    def test_table_and_exit(self):
        bars = {"bars": [bar()]}
        rep = report.build(bars, ctx(compare=compare(0.4, 0.5, False)), "v0.31.0")
        out = report.table(rep)
        self.assertIn("PASS", out)
        self.assertIn("p-new vs p-old (repeat r1, r2)", out)


GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]


class CheckTag(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        os.makedirs(os.path.join(self.d, ".github/ci/gate"))
        with open(os.path.join(self.d, ".github/ci/gate/bars.json"), "wb") as fh:
            fh.write(b'{"bars": []}\n')
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "c")
        self.sha = self.git("rev-parse", "HEAD")
        self.git("tag", "bench-g1")

    def git(self, *a):
        p = subprocess.run(GIT + list(a), cwd=self.d, capture_output=True, text=True, check=True)
        return p.stdout.strip()

    def tag(self, **over):
        f = {"release": "v1.2.3", "commit": self.sha, "result": "pass",
             "bars": hashlib.sha256(b'{"bars": []}\n').hexdigest()[:16], "runs": "bench-g1"}
        f.update(over)
        line = "gate-report: " + " ".join("%s=%s" % kv for kv in f.items())
        self.git("tag", "-f", "-a", "v1.2.3", "-m", "release\n\n" + line)

    def check(self):
        p = subprocess.run(["bash", os.path.join(HERE, "check-tag.sh"), "v1.2.3", self.sha], cwd=self.d,
                           capture_output=True, text=True)
        return p.returncode, p.stderr

    def test_a_matching_passing_line_is_accepted(self):
        self.tag()
        self.assertEqual(self.check()[0], 0)

    def test_refused(self):
        for over, why in (({"result": "fail"}, "did not pass"), ({"commit": "0" * 40}, "commit"),
                          ({"release": "v9.9.9"}, "release"), ({"bars": "0" * 16}, "bars.json"),
                          ({"runs": "bench-nope"}, "not a tag"), ({"runs": ""}, "no run")):
            self.tag(**over)
            code, err = self.check()
            self.assertEqual(code, 1, over)
            self.assertIn(why, err)

    def test_no_line_is_refused(self):
        self.git("tag", "-f", "-a", "v1.2.3", "-m", "release")
        self.assertEqual(self.check()[0], 1)


if __name__ == "__main__":
    unittest.main()
