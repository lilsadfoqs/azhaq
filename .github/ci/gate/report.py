#!/usr/bin/env python3
"""One report of every measured bar of a release: metric, value, bound, result, run.

  report.py --release v0.30.0 [--commit SHA] [--bench [NAME=]DIR] [--bench-prev [NAME=]DIR]
            [--parity-prev [NAME=]DIR --parity [NAME=]DIR [--repeat [NAME=]DIR [NAME=]DIR]]
            [--compete [NAME=]DIR ...] [--json] [--tag-line]

It reads folders the existing scripts fetched and never fetches or decrypts:
  --compete              one run folder containing public counts.json files, repeat for more runs
  --bench, --bench-prev  .github/ci/fetch.sh bench NAME DIR: the record DIR/<date>-<commit>.json
  --parity-prev          .github/ci/parity/fetch.sh NAME DIR for the previous release
  --parity               the same for the candidate, on the same ranges (the parity tag word that reuses the ranges)
  --repeat               two more runs of the candidate on those ranges: the repeat spread
NAME is the run's tag (bench-g0); without it the folder's name is used.

Of a parity folder it reads summary.json and summary-worklist.json, through
parity/summary.py compare. Bars live in bars.json beside this file; a bar applies
from the release its entry names. Results: pass, fail, undecided (the value is
inside the repeat spread of its bound), no value, no bound yet. Exit 0 only when
every bar that applies to the release passes.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
BARS = os.path.join(HERE, "bars.json")
SUMMARY = os.path.join(HERE, "..", "parity", "summary.py")
RECORD_RE = re.compile(r"^\d{4}-\d\d-\d\dT.*\.json$")

PASS, FAIL, UNDECIDED = "pass", "fail", "undecided"
NO_VALUE, NO_BOUND, LATER = "no value", "no bound yet", "later release"


class Missing(Exception):
    """A value that cannot be read; the message says why."""


def version(v):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", v)
    if not m:
        raise ValueError("not a release version: %s" % v)
    return tuple(int(x) for x in m.groups())


def num(x):
    return "-" if x is None else (("%.3f" % x).rstrip("0").rstrip(".") if isinstance(x, float) else str(x))


# Checks. Each takes (bar, ctx) and returns (value text, bound text, result, run, detail),
# or raises Missing.

def bench_record(ctx, prev=False):
    rec = ctx.bench_prev if prev else ctx.bench
    if rec is None:
        slot = "bench_prev" if prev else "bench"
        raise Missing(ctx.notes.get(slot) or ("no previous bench record given" if prev else "no bench record given"))
    return rec


def check_bench_all(bar, ctx):
    rec = bench_record(ctx)
    checks = rec["checks"]
    bad = [c for c in checks if not c["pass"]]
    if not checks:
        raise Missing("the bench record has no checks")
    value = "%d of %d checks pass" % (len(checks) - len(bad), len(checks))
    return value, "all pass", PASS if not bad else FAIL, ctx.runs.get("bench"), "%d failing" % len(bad)


def check_bench_keep(bar, ctx):
    now = {}
    for c in bench_record(ctx)["checks"]:
        now[c["name"]] = now.get(c["name"], True) and c["pass"]
    before = {}
    for c in bench_record(ctx, prev=True)["checks"]:
        before[c["name"]] = before.get(c["name"], True) and c["pass"]
    held = [n for n, ok in before.items() if ok]
    if not held:
        raise Missing("no check passed in the previous bench record")
    lost = [n for n in held if not now.get(n, False)]
    run = "%s vs %s" % (ctx.runs.get("bench"), ctx.runs.get("bench_prev"))
    return "%d of %d fail now" % (len(lost), len(held)), "0 fail", PASS if not lost else FAIL, run, ""


def parity_run(ctx):
    r = ctx.runs
    return "%s vs %s (repeat %s)" % (r.get("parity"), r.get("parity_prev"), r.get("repeat"))


def check_not_below_previous(bar, ctx):
    args = bar["args"]
    row = ctx.compare(args["file"])["total"].get(args["metric"])
    if not row or row["a"] is None or row["b"] is None:
        raise Missing("the metric is in neither or only one of the two builds' summaries")
    a, b = row["a"], row["b"]
    bound = "not below %s" % num(a)
    detail = "spread %s" % num(row["repeat_spread"])
    if b >= a:
        res = PASS
    elif row["within_repeat_spread"] is True:
        res = UNDECIDED
    else:
        res = FAIL
        if row["within_repeat_spread"] is None:
            detail = "no repeat given: no spread to count it against"
    return num(b), bound, res, parity_run(ctx), detail


def check_kinds_not_below(bar, ctx):
    tot = ctx.compare(bar["args"]["file"])["total"]
    kinds = sorted(k[len("kind "):-len(": leads")] for k in tot if k.startswith("kind ") and k.endswith(": leads"))
    worst, below, counted = PASS, [], 0
    for k in kinds:
        lead = tot["kind %s: leads" % k]
        la, lb = lead["a"], lead["b"]
        m = tot.get("kind %s: matched" % k)
        if m is None or None in (la, lb, m["a"], m["b"]):
            raise Missing("a lead kind has no counts in one of the builds")
        if la == 0 and lb == 0:
            continue
        counted += 1
        ra = m["a"] / la if la else 0.0
        rb = m["b"] / lb if lb else 0.0
        if rb + 1e-9 >= ra:
            continue
        below.append(k)
        if m["within_repeat_spread"] is True:
            worst = UNDECIDED if worst == PASS else worst
        else:
            worst = FAIL
    if not counted:
        raise Missing("no lead kind in either build")
    return "%d of %d kinds below" % (len(below), counted), "0 below", worst, parity_run(ctx), ", ".join(below)


def check_worklist_matches_wide(bar, ctx):
    wide, work = ctx.ranges("summary.json"), ctx.ranges("summary-worklist.json")
    both = sorted(set(wide) & set(work))
    if not both:
        raise Missing("no range has both summary files")
    fewer = 0
    for r in both:
        try:
            fewer += work[r]["identified"]["end"]["count"] < wide[r]["identified"]["end"]["count"]
        except (LookupError, TypeError):
            raise Missing("a range's summary has no count at the end")
    return "%d of %d ranges name fewer" % (fewer, len(both)), "0", PASS if not fewer else FAIL, ctx.runs.get("parity"), ""


def read_compete(inputs, commit):
    """Read only public count files. Keep both sides of each sample in its own run."""
    groups = {"estate": {}, "sites": {}, "passive": {}}
    seen = set()
    for name, folder in inputs:
        if name in seen:
            raise Missing("duplicate run " + name)
        seen.add(name)
        files = sorted(Path(folder).rglob("counts.json"))
        if not files:
            raise Missing("no counts.json in " + name)
        for path in files:
            row = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(row, dict):
                raise Missing("invalid counts in " + name)
            if commit and row.get("commit") != commit:
                raise Missing("different commit in " + name)
            kind = row["kind"]
            sample = path.parent.name
            if kind == "estate":
                sample, side = sample.rsplit("-", 1)
                pair = groups[kind].setdefault((name, sample), {})
                if side in pair or side not in ("azhaq", "stack"):
                    raise Missing("duplicate or unknown estate group")
                pair[side] = row
            else:
                key = (name, sample if kind == "sites" else "")
                if key in groups[kind]:
                    raise Missing("duplicate group in " + name)
                groups[kind][key] = row
    return groups


def estate_value(metric, pairs):
    if any(set(pair) != {"azhaq", "stack"} for pair in pairs):
        raise Missing("both groups are required for every range")
    field = {"T31-3a": "identified", "T31-3b": "seconds", "T31-4a": "product", "T31-4b": "version"}[metric]
    a, b = (sum(pair[side][field] for pair in pairs) for side in ("azhaq", "stack"))
    if field == "seconds":
        return time_value(a, b)
    if field == "identified":
        if any(p["azhaq"]["of"] != p["stack"]["of"] for p in pairs) or not b:
            raise Missing("no comparable reference issues")
        total = sum(p["stack"]["of"] for p in pairs)
        return f"{a} of {total} against {b} of {total} ({a/b:.0%})", a * 100 >= b * 95
    if not b:
        raise Missing("no reference identifications for " + field)
    return f"{a} against {b}", a >= b


def time_value(a, b):
    if b <= 0:
        raise Missing("no reference time")
    return f"{a:.0f} s against {b:.0f} s ({a/b:.2f}x)", a <= 2 * b


def passive_value(metric, windows):
    windows = sorted(windows, key=lambda w: w["started"])
    if metric.startswith("T32-3"):
        pairs = [(w["urls"]["azhaq-urls"], w["urls"]["gau"]) for w in windows]
        if metric == "T32-3b":
            return time_value(sum(a["seconds"] for a, b in pairs), sum(b["seconds"] for a, b in pairs))
        counts = [(a["reported"], b["reported"]) for a, b in pairs if b["reported"]]
        if not counts:
            raise Missing("no window with URLs from the reference")
        return ", ".join(f"{a} against {b}" for a, b in counts), all(100*a >= 95*b for a, b in counts)

    pairs = [(w["names"]["azhaq-subs"], w["names"]["subfinder"]) for w in windows]
    spaced = len(windows) == 3 and all(y["started"] - x["started"] >= 21600 for x, y in zip(windows, windows[1:]))
    if metric == "T32-4":
        peaks = [(a["max_peak_mb"], b["max_peak_mb"]) for a, b in pairs]
        if any(b <= 0 for a, b in peaks):
            raise Missing("missing reference memory")
        value = ", ".join(f"{a:.0f} MB against {b:.0f} MB ({a/b:.1f}x)" for a, b in peaks)
        if any(a > 2*b for a, b in peaks):
            return value, False
        return value, True if spaced else None

    if not spaced:
        a, b = sum(a["confirmed"] for a, b in pairs), sum(b["confirmed"] for a, b in pairs)
        ratio = f" ({a/b:.2f}x)" if b else ""
        return f"{a} against {b}{ratio}, all domains together", None
    size = windows[0]["domains"]
    ok = 0
    for w, (a, b) in zip(windows, pairs):
        ours, theirs = a["per_domain"], b["per_domain"]
        if not size or w["domains"] != size or len(ours) != size or len(theirs) != size or None in ours + theirs:
            raise Missing("incomplete per-domain counts")
        if any(x == y == 0 for x, y in zip(ours, theirs)):
            raise Missing("no confirmed names for either tool on a domain")
        ok += all(x * 100 >= y * 95 for x, y in zip(ours, theirs))
    return f"{ok} of 3 windows", ok >= 2


def sites_value(metric, sites):
    if metric == "T34-1":
        ratios = [s["matched_routes"] / s["reference_routes"] for s in sites if s["reference_routes"]]
        if not ratios:
            raise Missing("no reference routes confirmed")
        ok = sum(r >= .95 for r in ratios)
        return f"{ok} of {len(ratios)} sites at 95% or more (lowest {min(ratios):.2f})", ok == len(ratios)
    measured = [s["tools"] for s in sites if s["site_routes_confirmed"] and s["tools"].get("arjun", {}).get("params", 0) > 0]
    if not measured:
        raise Missing("no parameter comparison on a confirmed site")
    ok = sum(t["azhaq-params"]["params"] >= t["arjun"]["params"] for t in measured)
    return f"{ok} of {len(measured)} sites", ok == len(measured)


def check_compete(bar, ctx):
    metric = bar["id"]
    kind, reader = {"T31": ("estate", estate_value), "T32": ("passive", passive_value),
                    "T34": ("sites", sites_value)}[metric[:3]]
    if ctx.notes.get("compete"):
        raise Missing(ctx.notes["compete"])
    rows = ctx.compete.get(kind, {})
    if not rows:
        raise Missing("no head-to-head counts for " + kind)
    value, passed = reader(metric, list(rows.values()))
    runs = ", ".join(sorted({name for name, sample in rows}))
    if passed is None:
        return value, bar["bound"], NO_VALUE, runs, "three measurement windows required"
    return value, bar["bound"], PASS if passed else FAIL, runs, ""


def check_unmeasured(bar, ctx):
    raise Missing(bar.get("waits_for", "no reader for this source"))


CHECKS = {
    "compete": check_compete,
    "bench_all": check_bench_all,
    "bench_keep": check_bench_keep,
    "not_below_previous": check_not_below_previous,
    "kinds_not_below": check_kinds_not_below,
    "worklist_matches_wide": check_worklist_matches_wide,
    "unmeasured": check_unmeasured,
}


def evaluate(bar, ctx, release):
    """One table row for one bar."""
    row = {"id": bar["id"], "metric": bar["metric"], "source": bar["source"], "from": bar["from"],
           "value": None, "bound": bar["bound"] if bar["bound"] is not None else "none yet",
           "result": None, "run": None, "detail": "", "applies": True}
    if version(release) < version(bar["from"]):
        row.update(result=LATER, applies=False)
        return row
    try:
        value, bound, res, run, detail = CHECKS[bar["check"]](bar, ctx)
        row.update(value=value, run=run, detail=detail)
        if bar["bound"] is None:
            row["result"] = NO_BOUND
        else:
            row.update(bound=bound, result=res)
    except Missing as e:
        row.update(result=NO_BOUND if bar["bound"] is None else NO_VALUE, detail=str(e))
    except (LookupError, TypeError, ValueError) as e:
        row.update(result=NO_VALUE, detail="unreadable: %s" % type(e).__name__)
    return row


def build(bars, ctx, release):
    rows = [evaluate(b, ctx, release) for b in bars["bars"]]
    applied = [r for r in rows if r["applies"]]
    ok = all(r["result"] == PASS for r in applied)
    return {"release": release, "pass": ok, "rows": rows,
            "counts": {k: sum(r["result"] == k for r in rows) for k in (PASS, FAIL, UNDECIDED, NO_VALUE, NO_BOUND, LATER)}}


def table(rep):
    head = ("bar", "metric", "value", "bound", "result", "run")
    lines = [[r["id"], r["metric"], r["value"] or "-", r["bound"], r["result"], r["run"] or "-"] for r in rep["rows"]]
    w = [max(len(x[i]) for x in [head] + lines) for i in range(len(head))]
    out = ["  ".join(c.ljust(w[i]) for i, c in enumerate(row)).rstrip() for row in [head] + lines]
    out.insert(1, "  ".join("-" * n for n in w))
    c = rep["counts"]
    out += ["", "release %s: %s (%s)" % (rep["release"], "PASS" if rep["pass"] else "FAIL",
                                         ", ".join("%d %s" % (c[k], k) for k in c if c[k]))]
    why = [r for r in rep["rows"] if r["applies"] and r["result"] != PASS and r["detail"]]
    if why:
        out.append("")
        out += ["%s: %s" % (r["id"], r["detail"]) for r in why]
    return "\n".join(out) + "\n"


class Ctx:
    """What the checks read. Folders are read when a check asks, and only the named files."""

    def __init__(self, bench=None, bench_prev=None, compare=None, ranges=None, runs=None, notes=None, compete=None):
        self.compete = compete or {}
        self.bench, self.bench_prev, self.notes = bench, bench_prev, notes or {}
        self._compare, self._ranges = compare, ranges
        self.runs = runs or {}

    def compare(self, file):
        if self._compare is None:
            raise Missing("no parity folders given")
        return self._compare(file)

    def ranges(self, file):
        if self._ranges is None:
            raise Missing("no parity folder given")
        return self._ranges(file)


def run_arg(v):
    name, sep, path = v.partition("=")
    if not sep:
        path, name = v, os.path.basename(os.path.abspath(v))
    return name, path


def load_record(path, commit=None):
    names = sorted(n for n in os.listdir(path) if RECORD_RE.match(n)) if os.path.isdir(path) else []
    if not names:
        raise Missing("no bench record in the folder")
    with open(os.path.join(path, names[-1]), encoding="utf-8") as fh:
        rec = json.load(fh)
    if commit and not commit.startswith(rec.get("commit", "\0")):
        raise Missing("the bench record is of commit %s, not %s" % (rec.get("commit"), commit[:8]))
    return rec


def parity_compare(prev, cand, repeat):
    cache = {}

    def get(file):
        if file not in cache:
            cmd = [sys.executable, "-I", SUMMARY, "compare", prev, cand, "--file", file, "--json"]
            if repeat:
                cmd += ["--repeat", repeat[0], repeat[1]]
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode:
                raise Missing("summary.py compare failed: %s" % (p.stderr.strip().splitlines() or ["no message"])[-1][:120])
            cache[file] = json.loads(p.stdout)
        return cache[file]
    return get


def parity_ranges(folder):
    def get(file):
        out = {}
        for d in sorted(os.listdir(folder)):
            f = os.path.join(folder, d, file)
            if re.fullmatch(r"s\d+", d) and os.path.isfile(f):
                with open(f, encoding="utf-8") as fh:
                    out[d] = json.load(fh)
        if not out:
            raise Missing("no %s in any range folder" % file)
        return out
    return get


def tag_line(rep, commit, bars_sha, ctx):
    runs = [ctx.runs[k] for k in ("bench", "parity") if k in ctx.runs]
    runs.extend(ctx.runs.get("compete", []))
    return "gate-report: release=%s commit=%s result=%s bars=%s runs=%s" % (
        rep["release"], commit, "pass" if rep["pass"] else "fail", bars_sha, ",".join(runs))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--release", required=True)
    ap.add_argument("--commit")
    ap.add_argument("--compete", action="append", default=[])
    ap.add_argument("--bench")
    ap.add_argument("--bench-prev")
    ap.add_argument("--parity-prev")
    ap.add_argument("--parity")
    ap.add_argument("--repeat", nargs=2)
    ap.add_argument("--bars", default=BARS)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--tag-line", action="store_true", help="print the line a release tag's message carries")
    a = ap.parse_args(argv)
    with open(a.bars, "rb") as fh:
        raw = fh.read()
    bars = json.loads(raw)
    runs, rec, rec_prev, cmp_, rng = {}, None, None, None, None
    notes = {}
    if a.bench:
        runs["bench"], path = run_arg(a.bench)
        try:
            rec = load_record(path, a.commit)
        except Missing as e:
            notes["bench"] = str(e)
    if a.bench_prev:
        runs["bench_prev"], path = run_arg(a.bench_prev)
        try:
            rec_prev = load_record(path)
        except Missing as e:
            notes["bench_prev"] = str(e)
    if a.parity and a.parity_prev:
        runs["parity_prev"], prev = run_arg(a.parity_prev)
        runs["parity"], cand = run_arg(a.parity)
        rep = [run_arg(x) for x in a.repeat] if a.repeat else None
        if rep:
            runs["repeat"] = "%s, %s" % (rep[0][0], rep[1][0])
        cmp_ = parity_compare(prev, cand, [r[1] for r in rep] if rep else None)
        rng = parity_ranges(cand)
    inputs = [run_arg(v) for v in a.compete]
    runs["compete"] = [name for name, path in inputs]
    try:
        compete = read_compete(inputs, a.commit)
    except (OSError, LookupError, ValueError, TypeError, Missing) as err:
        notes["compete"] = "unreadable counts: " + str(err)
        compete = {}
    ctx = Ctx(rec, rec_prev, cmp_, rng, runs, notes, compete)
    report = build(bars, ctx, a.release)
    if a.tag_line:
        print(tag_line(report, a.commit or "", hashlib.sha256(raw).hexdigest()[:16], ctx))
    elif a.json:
        print(json.dumps(report, indent=1))
    else:
        sys.stdout.write(table(report))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
