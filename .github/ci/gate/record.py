"""record.py NAME DIR RUN: writes bench/compete/NAME.json from the public
counts.json files of the comparison run NAME (DIR is its folder on the
ci-results branch, RUN its GitHub Actions run ID). Then run
measurements.py --write."""
import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def samples(folder):
    out = []
    for path in sorted(Path(folder).rglob("counts.json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        if row["kind"] == "estate":
            sample, side = path.parent.name.rsplit("-", 1)
            row = {"kind": row.pop("kind"), "sample": sample, "side": side, **row}
        # A site's row does not say which site it is: the folder names a host.
        out.append(row)
    if not out:
        raise SystemExit("no counts.json in " + str(folder))
    return out


def record(name, folder, run, describe):
    rows = samples(folder)
    commits, kinds = {r.pop("commit") for r in rows}, {r["kind"] for r in rows}
    if len(commits) != 1 or len(kinds) != 1:
        raise SystemExit(f"{name}: a record is one group of one commit, got {sorted(kinds)} at {sorted(commits)}")
    started = min(r.pop("started") for r in rows)
    commit = commits.pop()
    return {"tag": name, "date": datetime.fromtimestamp(started, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "commit": commit, "version": describe(commit), "run": run, "samples": rows}


def describe(commit):
    return subprocess.run(["git", "describe", "--tags", "--match", "v*", "--abbrev=8", commit], cwd=ROOT,
                          check=True, capture_output=True, text=True).stdout.strip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("dir")
    parser.add_argument("run", type=int)
    a = parser.parse_args()
    data = record(a.name, a.dir, a.run, describe)
    path = ROOT / "bench/compete" / (a.name + ".json")
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(path.relative_to(ROOT), len(data["samples"]), "samples")
