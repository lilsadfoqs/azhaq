#!/usr/bin/env python3
"""shard.py: splits `go test -race` over N runners by measured test time.

  shard.py --shards N --index I [--fresh]   run shard I (writes times-I.json)
  shard.py --shards N [--plan]              print the plan: load per shard
  shard.py --shards N --check               every test lands in exactly one shard, and every test
                                            that docs/claims/ names as a proof is one that builds
  shard.py --refresh DIR                    rewrite test-times.json from the
                                            times-*.json of a run:
    gh run download RUN -p 'times-*' -D DIR && shard.py --refresh DIR
  shard.py --shards N --resolve DIR         the plan job: pick the times (below), write DIR/test-times.json
                                            and DIR/plan-meta.json
  shard.py --summary DIR --shards N         the job summary (markdown): wall time per shard, the spread, the
                                            tests with no recorded time; DIR holds plan-meta.json and times-*/
  --times FILE                              plan from FILE instead of the committed test-times.json

Refresh from a run with fresh=true (the nightly one): a run that kept results
reports a kept test's time from the run that made it. Commit the new file.

The times of a ci run are those of the newest successful nightly run's times-* upload, laid over the
committed file (a package the upload has replaces the file's). With no upload, or a failed download, the
committed file is used alone and the summary says so: a missing upload never fails a job. The plan job
resolves them once, and every shard plans from that one file, so the shards cannot disagree.

The packages come from `go list ./...`, each package's top-level tests from
its *_test.go files (nothing is compiled to list them). test-times.json holds
{package: {test: seconds}}. A package whose tests sum to more than THRESHOLD
is split by test, the others are whole units; a package or test missing from
the file counts as 1 s (a package) or the package's median (a test). Units go,
longest first, to the least loaded shard, so the same inputs give the same plan.
A shard also fails when a test that docs/claims/ names as the proof of a claim, and that the
shard ran, was skipped or did not run: a claim is proved only by a test that passed. A shard runs a split package's tests in batches of about BATCH seconds, in name
order: go test keeps a result per run, so a changed file that one test reads
runs again only that test's batch.
"""
import argparse
import glob
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TIMES = os.path.join(HERE, "test-times.json")
THRESHOLD = 20.0
BATCH = 20.0
NIGHTLY_RUNS = 5  # newest successful scheduled runs tried for an upload
UNKNOWN_SHOWN = 30
CLAIMS = os.path.join(HERE, "..", "..", "docs", "claims")
TEST_RE = re.compile(r"^func ((?:Test|Example|Fuzz)(?:[^\sa-z(]\w*)?)\(", re.M)


def list_tests(src):
    return TEST_RE.findall(src)


def claim_tests(path=CLAIMS):
    """{(package, test): [claim ids]}: the tests that docs/claims/*.tsv name as the proof of a claim."""
    out = {}
    lines = []
    for name in sorted(glob.glob(os.path.join(path, "*.tsv"))):
        lines += open(name, encoding="utf-8").read().splitlines()
    for line in lines:
        f = line.split("\t")
        if len(f) != 4 or line.startswith(("#", "@")):
            continue
        for spec in f[3].split(";"):
            kind, _, rest = spec.strip().partition(":")
            if kind != "test":
                continue
            pkg, _, names = rest.partition(":")
            for name in names.split(","):
                out.setdefault((pkg, name), []).append(f[0])
    return out


def claims_unbuilt(claims, inv):
    """Proofs that no test file of the build holds: a test renamed, removed or behind a build tag."""
    return ["claim %s: %s %s is not a test that builds" % (", ".join(ids), pkg, test)
            for (pkg, test), ids in sorted(claims.items()) if test not in inv.get(pkg, [])]


def claims_unrun(outcome, claims, assigned):
    """Proofs among this shard's tests that did not pass: skipped, or not run at all."""
    out = []
    for (pkg, test), ids in sorted(claims.items()):
        if (pkg, test) not in assigned:
            continue
        got = outcome.get((pkg, test))
        if got != "pass":
            why = "was skipped" if got == "skip" else "did not run" if got is None else "ended with " + got
            out.append("claim %s: %s %s %s, so the claim is not proved" % (", ".join(ids), pkg, test, why))
    return out


def go_packages():
    """[(path relative to the module, directory, [test files])], root is '.'."""
    mod = subprocess.check_output(["go", "list", "-m"], text=True).strip()
    out = subprocess.check_output(
        ["go", "list", "-f", '{{.ImportPath}}\t{{.Dir}}\t{{join .TestGoFiles ","}},{{join .XTestGoFiles ","}}', "./..."],
        text=True,
    )
    pkgs = []
    for line in out.splitlines():
        imp, d, files = line.split("\t")
        pkgs.append((relpath(imp, mod), d, [f for f in files.split(",") if f]))
    return pkgs


def relpath(imp, mod):
    if imp == mod:
        return "."
    return imp[len(mod) + 1:] if imp.startswith(mod + "/") else imp


def package_tests(d, files):
    names = []
    for f in sorted(files):
        with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
            names += list_tests(fh.read())
    return sorted(set(names))


def load_inventory(pkgs=None):
    """{package: [tests]} for the packages that have any."""
    inv = {}
    for rel, d, files in pkgs if pkgs is not None else go_packages():
        names = package_tests(d, files)
        if names:
            inv[rel] = names
    return inv


def load_times(path=TIMES):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def test_cost(pkg, test, times):
    known = times.get(pkg, {})
    if test in known:
        return float(known[test])
    return float(statistics.median(known.values())) if known else 1.0


def plan(inv, times, shards, threshold=THRESHOLD):
    """Returns [{'load': s, 'whole': [pkg], 'split': {pkg: [tests]}}] per shard."""
    units = []  # (cost, name, pkg, tests or None)
    for pkg, tests in inv.items():
        costs = {t: test_cost(pkg, t, times) for t in tests}
        if pkg not in times:
            units.append((1.0, pkg, pkg, None))
        elif sum(costs.values()) > threshold:
            units += [(c, pkg + "." + t, pkg, [t]) for t, c in costs.items()]
        else:
            units.append((sum(costs.values()), pkg, pkg, None))
    units.sort(key=lambda u: (-u[0], u[1]))
    out = [{"load": 0.0, "whole": [], "split": {}} for _ in range(shards)]
    for cost, _, pkg, tests in units:
        s = min(out, key=lambda x: x["load"])  # ties: the lowest index
        s["load"] += cost
        if tests is None:
            s["whole"].append(pkg)
        else:
            s["split"].setdefault(pkg, []).extend(tests)
    for s in out:
        s["whole"].sort()
        for t in s["split"].values():
            t.sort()
    return out


def check(inv, p):
    """Problems: a test in no shard or in two."""
    seen = {}
    for i, s in enumerate(p):
        for pkg in s["whole"]:
            for t in inv[pkg]:
                seen.setdefault((pkg, t), []).append(i)
        for pkg, tests in s["split"].items():
            for t in tests:
                seen.setdefault((pkg, t), []).append(i)
    bad = []
    for pkg, tests in inv.items():
        for t in tests:
            n = seen.get((pkg, t), [])
            if len(n) != 1:
                bad.append("%s %s is in %d shards %s" % (pkg, t, len(n), n))
    return bad


def batches(pkg, tests, times, limit=BATCH):
    """Tests in name order, cut into runs of at most limit seconds (or one test)."""
    out, cur, load = [], [], 0.0
    for t in sorted(tests):
        c = test_cost(pkg, t, times)
        if cur and load + c > limit:
            out.append(cur)
            cur, load = [], 0.0
        cur.append(t)
        load += c
    if cur:
        out.append(cur)
    return out


def pkg_arg(rel):
    return "./" + rel if rel != "." else "."


# Packages whose tests run in a random order; go test prints the seed (-test.shuffle N),
# and -shuffle=N replays it.
SHUFFLED = {"engine"}


def run_args(pkgs, tests=None, fresh=False):
    a = ["go", "test", "-race", "-json"]
    if fresh:
        a.append("-count=1")
    if pkgs and all(x in SHUFFLED for x in pkgs):
        a.append("-shuffle=on")
    if tests:
        a += ["-run", "^(" + "|".join(tests) + ")$"]
    return a + [pkg_arg(p) for p in pkgs]


def annotations(log):
    """The ::error:: lines of a failed run: a race's own frames first (a step
    shows ten annotations), then the FAIL and panic lines."""
    lines = log.splitlines()
    race = []
    for i, l in enumerate(lines):
        if "WARNING: DATA RACE" in l:
            race = [x for x in lines[i:i + 40] if re.search(r"(Write|Read) at|azhaq/[a-z]", x)][:6]
            break
    fail = [l for l in lines if re.search(
        r"--- FAIL|panic:|_test\.go:[0-9]+:|^FAIL|signal: |\[build failed\]|^# ", l)][:20]
    return ["::error::" + x.replace("%", "%25").replace("\r", "%0D") for x in race + fail]


class Run:
    """The state of one shard's `go test -json` runs."""

    def __init__(self, mod, out):
        self.mod, self.out = mod, out
        self.log = []
        self.failed = False
        self.tests = {}
        self.packages = {}
        self.outcome = {}  # (package, top-level test) -> pass, fail or skip

    def event(self, e):
        text = e.get("Output")
        if text:
            self.out.write(text)
            self.log.append(text)
        act = e.get("Action")
        pkg = e.get("Package")
        if act in ("pass", "fail", "skip") and pkg:
            rel = relpath(pkg, self.mod)
            test = e.get("Test")
            if test is None:
                if act != "skip":  # a split package runs in batches
                    self.packages[rel] = self.packages.get(rel, 0) + e.get("Elapsed", 0)
            elif "/" not in test:
                self.tests.setdefault(rel, {})[test] = e.get("Elapsed", 0)
                self.outcome[(rel, test)] = act
        if act == "fail" or act == "build-fail":
            self.failed = True

    def line(self, raw):
        raw = raw.rstrip("\n")
        try:
            e = json.loads(raw)
            if not isinstance(e, dict):
                raise ValueError
        except ValueError:
            self.out.write(raw + "\n")
            self.log.append(raw + "\n")
            return
        self.event(e)

    def go(self, args):
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding="utf-8", errors="replace")
        for raw in p.stdout:
            self.line(raw)
        if p.wait() != 0:
            self.failed = True
        self.out.flush()


def run_shard(inv, p, index, fresh, mod, times):
    s = p[index]
    run = Run(mod, sys.stdout)
    start = time.monotonic()
    # A shuffled package runs alone: -shuffle applies to every package of one go test.
    for group in ([x for x in s["whole"] if x in SHUFFLED], [x for x in s["whole"] if x not in SHUFFLED]):
        if group:
            run.go(run_args(group, fresh=fresh))
    for pkg, tests in sorted(s["split"].items()):
        for b in batches(pkg, tests, times):
            run.go(run_args([pkg], b, fresh))
    with open("times-%d.json" % index, "w") as f:
        json.dump({"shard": index, "wall": round(time.monotonic() - start, 1), "packages": run.packages,
                   "tests": run.tests}, f, indent=1, sort_keys=True)
        f.write("\n")
    assigned = {(pkg, t) for pkg in s["whole"] for t in inv[pkg]}
    assigned |= {(pkg, t) for pkg, tests in s["split"].items() for t in tests}
    unrun = [] if run.failed else claims_unrun(run.outcome, claim_tests(), assigned)
    for u in unrun:
        print("::error::" + u)
    if run.failed:
        for a in annotations("".join(run.log)):
            print(a)
        return 1
    return 1 if unrun else 0


def print_plan(inv, times, p):
    for i, s in enumerate(p):
        split = ", ".join("%s (%d tests)" % (k, len(v)) for k, v in sorted(s["split"].items()))
        print("shard %d: %6.1f s  whole: %d packages  split: %s" % (i, s["load"], len(s["whole"]), split or "-"))
        for pkg in s["whole"]:
            c = sum(test_cost(pkg, t, times) for t in inv[pkg])
            if c >= 5:
                print("    %-40s %6.1f s" % (pkg, c))
        for pkg, tests in sorted(s["split"].items()):
            print("    %-40s %6.1f s  %s" % (pkg, sum(test_cost(pkg, t, times) for t in tests),
                                             ", ".join(tests[:3]) + (", ..." if len(tests) > 3 else "")))


def read_times_dir(d):
    """({package: {test: seconds}}, number of files) from the times-*.json files under d."""
    merged = {}
    files = sorted(glob.glob(os.path.join(d, "**", "times-*.json"), recursive=True))
    for f in files:
        with open(f) as fh:
            for pkg, tests in json.load(fh).get("tests", {}).items():
                merged.setdefault(pkg, {}).update(tests)
    return merged, len(files)


def overlay(base, new):
    """base with each package of new replacing the package's entry."""
    out = {pkg: dict(tests) for pkg, tests in base.items()}
    out.update({pkg: {t: round(v, 2) for t, v in sorted(tests.items())} for pkg, tests in new.items()})
    return out


def refresh(d, path=TIMES):
    merged, n = read_times_dir(d)
    if not n:
        print("no times-*.json under %s" % d, file=sys.stderr)
        return 1
    times = overlay(load_times(path), merged)
    with open(path, "w") as f:
        json.dump(times, f, indent=1, sort_keys=True)
        f.write("\n")
    print("%s: %d packages from %d files" % (path, len(merged), n))
    return 0


def run_gh(args):
    """(exit code, stdout) of gh; gh missing or hung is a failure, not an exception."""
    try:
        p = subprocess.run(["gh"] + args, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)
    return p.returncode, p.stdout if p.returncode == 0 else p.stderr or p.stdout


def newest_upload(dest, gh=run_gh, tries=NIGHTLY_RUNS):
    """(upload or None, notes): the times of the newest successful scheduled run that uploaded any.
    An upload is {'run': id, 'created': time, 'times': {package: {test: seconds}}}."""
    notes = []
    rc, out = gh(["run", "list", "--workflow", "ci.yml", "--event", "schedule", "--status", "success",
                  "--limit", str(tries), "--json", "databaseId,createdAt"])
    try:
        runs = json.loads(out) if rc == 0 else None
    except ValueError:
        runs = None
    if runs is None:
        return None, ["could not list the scheduled runs: " + out.strip()[:200]]
    if not runs:
        return None, ["no successful scheduled run"]
    for r in runs:
        rid = r.get("databaseId")
        rc, out = gh(["run", "download", str(rid), "-p", "times-*", "-D", os.path.join(dest, str(rid))])
        if rc != 0:
            notes.append("run %s: download failed: %s" % (rid, out.strip()[:200]))
            continue
        try:
            times, _ = read_times_dir(os.path.join(dest, str(rid)))
        except (OSError, ValueError, AttributeError) as e:
            notes.append("run %s: unreadable times: %s" % (rid, e))
            continue
        if times:
            return {"run": rid, "created": r.get("createdAt", ""), "times": times}, notes
        notes.append("run %s: no per-test times in its upload" % rid)
    return None, notes


def unknown_tests(inv, times):
    """[(package, test)] of the tests that have no recorded time (TestMain is a hook, never timed)."""
    return [(pkg, t) for pkg, tests in sorted(inv.items()) for t in tests
            if t != "TestMain" and t not in times.get(pkg, {})]


def resolve(inv, committed, shards, dest, gh=run_gh):
    """(times, meta): the times to plan from, and what the summary says about them."""
    up, notes = newest_upload(dest, gh)
    if up:
        times = overlay(committed, up["times"])
        meta = {"source": "nightly", "run": up["run"], "created": up["created"]}
    else:
        times = committed
        meta = {"source": "committed", "run": None, "created": ""}
    unknown = unknown_tests(inv, times)
    meta.update(
        notes=notes, shards=shards,
        planned=[round(s["load"], 1) for s in plan(inv, times, shards)],
        unknown_count=len(unknown),
        unknown=["%s %s" % u for u in unknown[:UNKNOWN_SHOWN]],
    )
    return times, meta


def write_resolved(times, meta, d):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "test-times.json"), "w") as f:
        json.dump(times, f, sort_keys=True)
        f.write("\n")
    with open(os.path.join(d, "plan-meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
        f.write("\n")


def describe_source(meta):
    if meta.get("source") == "nightly":
        return "the newest nightly run (run %s, %s), over the committed test-times.json" % (
            meta.get("run"), meta.get("created") or "time unknown")
    return "the committed test-times.json (no nightly upload was used)"


def summary(d, shards):
    """Markdown for the job summary: never raises, whatever is missing."""
    try:
        with open(os.path.join(d, "plan-meta.json")) as f:
            meta = json.load(f)
    except (OSError, ValueError):
        meta = {}
    walls = {}
    for f in sorted(glob.glob(os.path.join(d, "**", "times-*.json"), recursive=True)):
        try:
            with open(f) as fh:
                e = json.load(fh)
            if "wall" in e:
                walls[int(e["shard"])] = float(e["wall"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
    planned = meta.get("planned") or []
    out = ["### Test shards", "", "Packed from: " + (describe_source(meta) if meta else "unknown (no plan file)")]
    for n in meta.get("notes") or []:
        out.append("- note: " + n)
    out += ["", "| shard | planned load (s) | wall time (s) |", "|---|---|---|"]
    for i in range(shards):
        out.append("| %d | %s | %s |" % (i, "%.1f" % planned[i] if i < len(planned) else "-",
                                         "%.1f" % walls[i] if i in walls else "not reported"))
    if len(walls) > 1:
        hi, lo = max(walls, key=walls.get), min(walls, key=walls.get)
        out += ["", "Longest minus shortest: **%.1f s** (shard %d at %.1f s, shard %d at %.1f s)"
                % (walls[hi] - walls[lo], hi, walls[hi], lo, walls[lo])]
    elif walls:
        out += ["", "Longest minus shortest: only one shard reported."]
    else:
        out += ["", "Longest minus shortest: no shard reported a wall time."]
    n = meta.get("unknown_count")
    if n is None:
        out += ["", "Tests with no recorded time: unknown (no plan file)."]
    elif n == 0:
        out += ["", "Tests with no recorded time: 0."]
    else:
        names = meta.get("unknown") or []
        out += ["", "Tests with no recorded time: %d (packed at a guess)%s" % (
            n, "; the first %d:" % len(names) if n > len(names) else ":")]
        out += ["- `%s`" % x for x in names]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1], add_help=True)
    ap.add_argument("--shards", type=int)
    ap.add_argument("--index", type=int)
    ap.add_argument("--fresh", action="store_true", help="ignore kept test results (-count=1)")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--refresh", metavar="DIR")
    ap.add_argument("--resolve", metavar="DIR")
    ap.add_argument("--summary", metavar="DIR")
    ap.add_argument("--times", metavar="FILE", default=TIMES)
    ap.add_argument("--threshold", type=float, default=THRESHOLD)
    a = ap.parse_args(argv)
    if a.refresh:
        return refresh(a.refresh)
    if not a.shards or a.shards < 1:
        ap.error("--shards N is needed")
    if a.summary:
        sys.stdout.write(summary(a.summary, a.shards))
        return 0
    pkgs = go_packages()
    inv = load_inventory(pkgs)
    times = load_times(a.times)
    if a.resolve:
        with tempfile.TemporaryDirectory() as tmp:
            times, meta = resolve(inv, times, a.shards, tmp)
        write_resolved(times, meta, a.resolve)
        print("times from %s; %d tests with no recorded time" % (describe_source(meta), meta["unknown_count"]))
        for n in meta["notes"]:
            print("note: " + n)
        return 0
    p = plan(inv, times, a.shards, a.threshold)
    if a.check:
        bad = check(inv, p) + claims_unbuilt(claim_tests(), inv)
        for pkg in times:
            if pkg not in inv:
                print("warning: test-times.json has %s, which has no tests" % pkg, file=sys.stderr)
        for pkg, tests in inv.items():
            gone = sorted(set(times.get(pkg, {})) - set(tests))
            if gone:
                print("warning: test-times.json has %s tests that no longer exist: %s" % (pkg, ", ".join(gone)),
                      file=sys.stderr)
        if bad:
            print("\n".join(bad), file=sys.stderr)
            return 1
        print("ok: %d tests in %d packages, each in exactly one of %d shards"
              % (sum(len(t) for t in inv.values()), len(inv), a.shards))
        return 0
    if a.index is None:
        print_plan(inv, times, p)
        return 0
    if not 0 <= a.index < a.shards:
        ap.error("--index must be in 0..%d" % (a.shards - 1))
    mod = subprocess.check_output(["go", "list", "-m"], text=True).strip()
    return run_shard(inv, p, a.index, a.fresh, mod, times)


if __name__ == "__main__":
    sys.exit(main())
