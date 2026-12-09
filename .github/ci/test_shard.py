import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shard  # noqa: E402


class ListTests(unittest.TestCase):
    def test_names(self):
        src = (
            "package x\n"
            "func TestA(t *testing.T) {}\n"
            "func Test_b(t *testing.T) {}\n"
            "func Test9(t *testing.T) {}\n"
            "func Test(t *testing.T) {}\n"
            "func TestÉcole(t *testing.T) {}\n"
            "func ExampleFoo() {}\n"
            "func FuzzBar(f *testing.F) {}\n"
            "func Testing(t *testing.T) {}\n"
            "func testHelper(t *testing.T) {}\n"
            "func TestWithGeneric[T any](t *testing.T) {}\n"
            "func (s *S) TestMethod(t *testing.T) {}\n"
            "  func TestIndented(t *testing.T) {}\n"
        )
        self.assertEqual(
            shard.list_tests(src),
            ["TestA", "Test_b", "Test9", "Test", "TestÉcole", "ExampleFoo", "FuzzBar"],
        )

    def test_package_tests_reads_files_once(self):
        with tempfile.TemporaryDirectory() as d:
            for name, body in (("a_test.go", "func TestA(t *testing.T) {}\n"),
                               ("b_test.go", "func TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n")):
                with open(os.path.join(d, name), "w") as f:
                    f.write(body)
            self.assertEqual(shard.package_tests(d, ["b_test.go", "a_test.go"]), ["TestA", "TestB"])


INV = {
    "big": ["T%d" % i for i in range(10)],
    "small": ["A", "B"],
    "tiny": ["C"],
    "new": ["D", "E"],
}
TIMES = {
    "big": {"T%d" % i: 10.0 for i in range(10)},
    "small": {"A": 3.0, "B": 2.0},
    "tiny": {"C": 0.5},
}


class Plan(unittest.TestCase):
    def test_every_test_once(self):
        for n in (1, 2, 3, 6, 20):
            p = shard.plan(INV, TIMES, n)
            self.assertEqual(shard.check(INV, p), [], n)

    def test_deterministic(self):
        self.assertEqual(shard.plan(INV, TIMES, 4), shard.plan(dict(reversed(INV.items())), TIMES, 4))

    def test_big_package_is_split_small_ones_whole(self):
        p = shard.plan(INV, TIMES, 4)
        split = {k for s in p for k in s["split"]}
        whole = {k for s in p for k in s["whole"]}
        self.assertEqual(split, {"big"})
        self.assertEqual(whole, {"small", "tiny", "new"})

    def test_balanced(self):
        p = shard.plan(INV, TIMES, 4)
        loads = sorted(s["load"] for s in p)
        self.assertLessEqual(loads[-1] - loads[0], 10.0)

    def test_missing_costs(self):
        self.assertEqual(shard.test_cost("nope", "X", TIMES), 1.0)
        self.assertEqual(shard.test_cost("small", "Z", TIMES), 2.5)  # the median
        self.assertEqual(shard.test_cost("small", "A", TIMES), 3.0)

    def test_new_test_in_a_split_package_is_counted(self):
        inv = {"big": INV["big"] + ["New"]}
        p = shard.plan(inv, TIMES, 3)
        self.assertEqual(shard.check(inv, p), [])
        self.assertEqual(sum(s["load"] for s in p), 100.0 + 10.0)

    def test_check_finds_a_lost_and_a_doubled_test(self):
        p = shard.plan(INV, TIMES, 2)
        p[0]["split"]["big"].remove(p[0]["split"]["big"][0])
        self.assertEqual(len(shard.check(INV, p)), 1)
        p[1]["whole"].append("tiny")
        p[0]["whole"].append("tiny")
        self.assertEqual(len(shard.check(INV, p)), 2)


class RunArgs(unittest.TestCase):
    def test_args(self):
        self.assertEqual(shard.run_args(["a", "."]), ["go", "test", "-race", "-json", "./a", "."])
        self.assertEqual(
            shard.run_args(["a"], ["T1", "T2"], fresh=True),
            ["go", "test", "-race", "-json", "-count=1", "-run", "^(T1|T2)$", "./a"],
        )

    def test_a_shuffled_package_gets_a_seed(self):
        self.assertEqual(shard.run_args(["engine"]), ["go", "test", "-race", "-json", "-shuffle=on", "./engine"])
        self.assertEqual(shard.run_args(["engine"], ["T1"])[4:6], ["-shuffle=on", "-run"])
        self.assertNotIn("-shuffle=on", shard.run_args(["engine", "a"]))

    def test_batches_cut_by_time_in_name_order(self):
        times = {"p": {"A": 15, "B": 10, "C": 30, "D": 1}}
        self.assertEqual(shard.batches("p", ["D", "C", "B", "A"], times, limit=20),
                         [["A"], ["B"], ["C"], ["D"]])
        self.assertEqual(shard.batches("p", ["A", "D"], times, limit=20), [["A", "D"]])
        self.assertEqual(shard.batches("p", [], times), [])

    def test_relpath(self):
        self.assertEqual(shard.relpath("m/x", "m"), "x")
        self.assertEqual(shard.relpath("m", "m"), ".")


def events(*es):
    return [json.dumps(e) + "\n" for e in es]


class Events(unittest.TestCase):
    def feed(self, lines):
        out = io.StringIO()
        r = shard.Run("m", out)
        for l in lines:
            r.line(l)
        return r, out.getvalue()

    def test_pass_records_times(self):
        r, out = self.feed(events(
            {"Action": "run", "Package": "m/a", "Test": "TestA"},
            {"Action": "output", "Package": "m/a", "Test": "TestA", "Output": "--- PASS: TestA (0.10s)\n"},
            {"Action": "pass", "Package": "m/a", "Test": "TestA", "Elapsed": 0.1},
            {"Action": "pass", "Package": "m/a", "Test": "TestA/sub", "Elapsed": 0.05},
            {"Action": "pass", "Package": "m/a", "Elapsed": 0.4},
            {"Action": "skip", "Package": "m/none", "Elapsed": 0},
        ))
        self.assertFalse(r.failed)
        self.assertEqual(r.tests, {"a": {"TestA": 0.1}})
        self.assertEqual(r.packages, {"a": 0.4})
        self.assertEqual(out, "--- PASS: TestA (0.10s)\n")

    def test_fail_and_build_output(self):
        r, out = self.feed(events(
            {"ImportPath": "m/a [m/a.test]", "Action": "build-output", "Output": "a.go:1: bad\n"},
            {"ImportPath": "m/a [m/a.test]", "Action": "build-fail"},
        ) + ["# m/a\n"])
        self.assertTrue(r.failed)
        self.assertEqual(out, "a.go:1: bad\n# m/a\n")

    def test_test_fail(self):
        r, _ = self.feed(events({"Action": "fail", "Package": "m/a", "Test": "TestA", "Elapsed": 1}))
        self.assertTrue(r.failed)
        self.assertEqual(r.tests["a"]["TestA"], 1)


class Claims(unittest.TestCase):
    def ledger(self, text):
        d = tempfile.mkdtemp()
        for name, body in (text if isinstance(text, dict) else {"claims.tsv": text}).items():
            with open(os.path.join(d, name), "w") as f:
                f.write(body)
        return shard.claim_tests(d)

    def test_reads_the_test_proofs_only(self):
        got = self.ledger(
            "# a comment\n@cover README.md\n"
            "a.one\tREADME.md\ttext of one\ttest:cmd/x:TestA,TestB;bench:a check;test:internal/y:TestC\n"
            "a.two\tREADME.md\ttext of two\ttest:cmd/x:TestA\n"
            "a.note\tREADME.md\ttext of note\tnote:why it is not a behaviour\n")
        self.assertEqual(got, {("cmd/x", "TestA"): ["a.one", "a.two"], ("cmd/x", "TestB"): ["a.one"],
                               ("internal/y", "TestC"): ["a.one"]})

    def test_reads_every_file_of_the_ledger(self):
        got = self.ledger({
            "commands-run.tsv": "a.one\tREADME.md\ttext of one\ttest:cmd/x:TestA\n",
            "README.tsv": "@cover README.md\na.two\tREADME.md\ttext of two\ttest:cmd/x:TestA\n",
            "notes.txt": "a.three\tREADME.md\ttext of three\ttest:cmd/x:TestC\n"})
        self.assertEqual(got, {("cmd/x", "TestA"): ["a.two", "a.one"]})

    def test_a_proof_that_does_not_build_is_a_problem(self):
        claims = {("cmd/x", "TestA"): ["a.one"], ("cmd/x", "TestGone"): ["a.two"]}
        bad = shard.claims_unbuilt(claims, {"cmd/x": ["TestA", "TestOther"]})
        self.assertEqual(len(bad), 1)
        self.assertIn("a.two", bad[0])
        self.assertIn("TestGone", bad[0])

    def test_a_proof_that_was_skipped_or_did_not_run_is_a_problem(self):
        claims = {("cmd/x", "TestA"): ["a.one"], ("cmd/x", "TestB"): ["a.two"], ("cmd/x", "TestC"): ["a.three"],
                  ("cmd/other", "TestD"): ["a.four"]}
        outcome = {("cmd/x", "TestA"): "pass", ("cmd/x", "TestB"): "skip"}
        assigned = {("cmd/x", "TestA"), ("cmd/x", "TestB"), ("cmd/x", "TestC")}
        bad = shard.claims_unrun(outcome, claims, assigned)
        self.assertEqual(len(bad), 2)
        self.assertIn("a.two", bad[0] + bad[1])
        self.assertIn("was skipped", bad[0])
        self.assertIn("did not run", bad[1])

    def test_a_run_records_what_each_test_did(self):
        out = io.StringIO()
        r = shard.Run("m", out)
        for l in events(
            {"Action": "pass", "Package": "m/a", "Test": "TestA", "Elapsed": 0.1},
            {"Action": "skip", "Package": "m/a", "Test": "TestB", "Elapsed": 0},
            {"Action": "pass", "Package": "m/a", "Test": "TestB/sub", "Elapsed": 0},
        ):
            r.line(l)
        self.assertEqual(r.outcome, {("a", "TestA"): "pass", ("a", "TestB"): "skip"})

    def test_the_repository_proofs_build(self):
        inv = shard.load_inventory()
        self.assertEqual(shard.claims_unbuilt(shard.claim_tests(), inv), [])


class Annotations(unittest.TestCase):
    def test_race_frames_first(self):
        log = "\n".join([
            "=== RUN TestX",
            "WARNING: DATA RACE",
            "Write at 0x00c000 by goroutine 8:",
            "  github.com/lilsadfoqs/azhaq/internal/x.f()",
            "      /src/x.go:10 +0x1",
            "Previous read at 0x00c000 by goroutine 7:",
            "--- FAIL: TestX (0.01s)",
            "    x_test.go:12: boom",
            "FAIL",
        ])
        a = shard.annotations(log)
        self.assertEqual(a[0], "::error::Write at 0x00c000 by goroutine 8:")
        self.assertIn("::error::  github.com/lilsadfoqs/azhaq/internal/x.f()", a)
        self.assertIn("::error::--- FAIL: TestX (0.01s)", a)
        self.assertIn("::error::    x_test.go:12: boom", a)
        self.assertLess(a.index("::error::Write at 0x00c000 by goroutine 8:"), a.index("::error::--- FAIL: TestX (0.01s)"))

    def test_escapes_percent(self):
        self.assertEqual(shard.annotations("--- FAIL: 100%\n"), ["::error::--- FAIL: 100%25"])

    def test_none(self):
        self.assertEqual(shard.annotations("ok  \tm/a\t0.1s\n"), [])


class Refresh(unittest.TestCase):
    def test_merges_shards_and_keeps_other_packages(self):
        with tempfile.TemporaryDirectory() as d:
            for i, tests in enumerate(({"big": {"T1": 1.234}}, {"big": {"T2": 2.0}, "other": {"X": 3.0}})):
                os.makedirs(os.path.join(d, "times-%d" % i))
                with open(os.path.join(d, "times-%d" % i, "times-%d.json" % i), "w") as f:
                    json.dump({"shard": i, "packages": {}, "tests": tests}, f)
            path = os.path.join(d, "test-times.json")
            with open(path, "w") as f:
                json.dump({"big": {"Gone": 9}, "kept": {"K": 1}}, f)
            self.assertEqual(shard.refresh(d, path), 0)
            with open(path) as f:
                got = json.load(f)
        self.assertEqual(got, {"big": {"T1": 1.23, "T2": 2.0}, "other": {"X": 3.0}, "kept": {"K": 1}})


def write_upload(root, run, tests, wall=None):
    """What `gh run download -p 'times-*' -D root/run` leaves: one folder per shard."""
    for i, t in enumerate(tests):
        d = os.path.join(root, str(run), "times-%d" % i)
        os.makedirs(d, exist_ok=True)
        e = {"shard": i, "packages": {}, "tests": t}
        if wall is not None:
            e["wall"] = wall[i]
        with open(os.path.join(d, "times-%d.json" % i), "w") as f:
            json.dump(e, f)


def fake_gh(runs, uploads, dest_calls=None):
    """A gh stand-in: `run list` answers runs; `run download ID -D DIR` writes uploads[ID] or fails."""
    def gh(args):
        if args[:2] == ["run", "list"]:
            if runs is None:
                return 1, "HTTP 403"
            return 0, json.dumps(runs)
        rid = int(args[2])
        if dest_calls is not None:
            dest_calls.append(rid)
        if rid not in uploads:
            return 1, "no artifact for run %d" % rid
        write_upload(os.path.dirname(args[args.index("-D") + 1]), rid, uploads[rid])
        return 0, ""
    return gh


RUNS = [{"databaseId": 30, "createdAt": "2026-12-08T03:17:00Z"}, {"databaseId": 20, "createdAt": "2026-12-07T03:17:00Z"}]


class NightlyUpload(unittest.TestCase):
    def test_the_newest_upload_wins_and_is_laid_over_the_file(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            up, notes = shard.newest_upload(d, fake_gh(RUNS, {30: [{"small": {"A": 9.0}}, {"new": {"D": 4.0}}],
                                                              20: [{"small": {"A": 1.0}}]}, calls))
            self.assertEqual(calls, [30])
            self.assertEqual(notes, [])
            self.assertEqual(up["run"], 30)
            self.assertEqual(up["created"], "2026-12-08T03:17:00Z")
            times, meta = shard.resolve(INV, TIMES, 3, d, fake_gh(RUNS, {30: [{"small": {"A": 9.0}}, {"new": {"D": 4.0}}]}))
        self.assertEqual(times["small"], {"A": 9.0})  # the upload's package replaces the file's
        self.assertEqual(times["big"], TIMES["big"])  # a package the upload lacks keeps the file's
        self.assertEqual(times["new"], {"D": 4.0})
        self.assertEqual((meta["source"], meta["run"]), ("nightly", 30))

    def test_a_failed_download_tries_the_next_run(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            up, notes = shard.newest_upload(d, fake_gh(RUNS, {20: [{"small": {"A": 1.0}}]}, calls))
        self.assertEqual(calls, [30, 20])
        self.assertEqual(up["run"], 20)
        self.assertEqual(len(notes), 1)
        self.assertIn("run 30", notes[0])

    def test_an_upload_without_tests_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            up, notes = shard.newest_upload(d, fake_gh(RUNS[:1], {30: [{}]}))
        self.assertIsNone(up)
        self.assertIn("no per-test times", notes[0])


class Fallback(unittest.TestCase):
    def resolve(self, gh):
        with tempfile.TemporaryDirectory() as d:
            return shard.resolve(INV, TIMES, 3, d, gh)

    def test_no_run_gives_the_committed_file(self):
        times, meta = self.resolve(fake_gh([], {}))
        self.assertEqual(times, TIMES)
        self.assertEqual((meta["source"], meta["run"]), ("committed", None))
        self.assertEqual(meta["notes"], ["no successful scheduled run"])

    def test_a_failed_listing_gives_the_committed_file(self):
        times, meta = self.resolve(fake_gh(None, {}))
        self.assertEqual(times, TIMES)
        self.assertEqual(meta["source"], "committed")
        self.assertIn("HTTP 403", meta["notes"][0])

    def test_every_download_failing_gives_the_committed_file(self):
        times, meta = self.resolve(fake_gh(RUNS, {}))
        self.assertEqual(times, TIMES)
        self.assertEqual(meta["source"], "committed")
        self.assertEqual(len(meta["notes"]), 2)

    def test_a_missing_gh_and_unreadable_output_never_raise(self):
        def no_gh(args):
            return 1, "[Errno 2] No such file or directory: 'gh'"
        self.assertEqual(self.resolve(no_gh)[1]["source"], "committed")
        self.assertEqual(self.resolve(lambda a: (0, "not json"))[1]["source"], "committed")

    def test_run_gh_reports_a_missing_binary(self):
        old = os.environ["PATH"]
        os.environ["PATH"] = ""
        try:
            self.assertEqual(shard.run_gh(["run", "list"])[0], 1)
        finally:
            os.environ["PATH"] = old

    def test_the_plan_from_the_resolved_times_is_the_one_every_shard_reads(self):
        times, meta = self.resolve(fake_gh([], {}))
        with tempfile.TemporaryDirectory() as d:
            shard.write_resolved(times, meta, d)
            again = shard.load_times(os.path.join(d, "test-times.json"))
        self.assertEqual(shard.plan(INV, again, 3), shard.plan(INV, times, 3))


class Unknown(unittest.TestCase):
    def test_lists_tests_with_no_time_and_whole_packages_without_one(self):
        self.assertEqual(shard.unknown_tests(INV, TIMES), [("new", "D"), ("new", "E")])
        times = {"small": {"A": 1.0}}
        got = shard.unknown_tests(INV, times)
        self.assertIn(("small", "B"), got)
        self.assertNotIn(("small", "A"), got)
        self.assertEqual(len(got), 10 + 1 + 1 + 2)

    def test_testmain_is_not_a_test_to_time(self):
        self.assertEqual(shard.unknown_tests({"p": ["TestMain", "TestA"]}, {}), [("p", "TestA")])

    def test_the_meta_counts_all_and_names_thirty(self):
        inv = {"p": ["T%d" % i for i in range(45)]}
        with tempfile.TemporaryDirectory() as d:
            _, meta = shard.resolve(inv, {}, 2, d, fake_gh([], {}))
        self.assertEqual(meta["unknown_count"], 45)
        self.assertEqual(len(meta["unknown"]), 30)
        self.assertEqual(meta["unknown"][0], "p T0")
        self.assertEqual(len(meta["planned"]), 2)


class Summary(unittest.TestCase):
    def dir(self, meta, wall):
        d = tempfile.mkdtemp()
        if meta is not None:
            with open(os.path.join(d, "plan-meta.json"), "w") as f:
                json.dump(meta, f)
        write_upload(d, "x", [{} for _ in wall], wall)
        return d

    def test_walls_spread_source_and_unknown(self):
        meta = {"source": "nightly", "run": 30, "created": "2026-12-08T03:17:00Z", "notes": ["run 31: download failed: x"],
                "planned": [10.0, 12.5, 11.0], "unknown_count": 32, "unknown": ["p T%d" % i for i in range(30)]}
        text = shard.summary(self.dir(meta, [100.0, 160.5, 130.0]), 3)
        self.assertIn("run 30, 2026-12-08T03:17:00Z", text)
        self.assertIn("note: run 31: download failed: x", text)
        self.assertIn("| 1 | 12.5 | 160.5 |", text)
        self.assertIn("Longest minus shortest: **60.5 s** (shard 1 at 160.5 s, shard 0 at 100.0 s)", text)
        self.assertIn("Tests with no recorded time: 32 (packed at a guess); the first 30:", text)
        self.assertEqual(text.count("- `p T"), 30)

    def test_committed_source_and_no_unknown(self):
        meta = {"source": "committed", "planned": [1.0, 1.0], "unknown_count": 0, "unknown": [], "notes": []}
        text = shard.summary(self.dir(meta, [5.0, 5.0]), 2)
        self.assertIn("the committed test-times.json (no nightly upload was used)", text)
        self.assertIn("Tests with no recorded time: 0.", text)

    def test_a_shard_that_did_not_report_and_a_missing_plan_do_not_break_it(self):
        text = shard.summary(self.dir(None, [5.0]), 3)
        self.assertIn("| 2 | - | not reported |", text)
        self.assertIn("only one shard reported", text)
        self.assertIn("unknown (no plan file)", text)
        self.assertIn("no shard reported", shard.summary(tempfile.mkdtemp(), 2))


if __name__ == "__main__":
    unittest.main()
