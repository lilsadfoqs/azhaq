#!/bin/bash
# The install check's last step: install azhaq with scripts/install.sh, then
# map a local fixture with the installed binary from a clean profile (an empty
# HOME, an empty working directory) and check the result.
#
# usage: install-first-map.sh -v VERSION [-f DIST_DIR] [-m SECONDS] [-b BINARY]
#   -v VERSION  the release tag (or snapshot version) to install
#   -f DIST_DIR install from this local directory, as install.sh -f does
#               (without it install.sh downloads the release, checks the signature)
#   -m SECONDS  fail when install start to first result takes longer (default 120)
#   -b BINARY   skip the install and map with this binary (for the script's tests)
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
VERSION= FROM= BIN= MAX=120
while getopts 'v:f:m:b:' o; do
  case $o in
    v) VERSION=$OPTARG ;;
    f) FROM=$OPTARG ;;
    m) MAX=$OPTARG ;;
    b) BIN=$OPTARG ;;
    *) sed -n '2,12p' "$0" >&2; exit 2 ;;
  esac
done
[ -n "$BIN" ] || [ -n "$VERSION" ] || { echo "install-first-map: -v VERSION or -b BINARY is needed" >&2; exit 2; }

ROOT=$(mktemp -d)
SERVER=
cleanup() { [ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null || true; rm -rf "$ROOT"; }
trap cleanup EXIT

SECONDS=0
if [ -z "$BIN" ]; then
  args=(-v "$VERSION" -d "$ROOT/bin")
  [ -z "$FROM" ] || args+=(-f "$FROM")
  sh "$HERE/../../scripts/install.sh" "${args[@]}"
  BIN=$ROOT/bin/azhaq
fi

# A home with nothing in it, and a working directory inside it: the run
# folder is ./.azhaq there, so every byte azhaq keeps must land under home/.
HOME_DIR=$ROOT/home WORK=$ROOT/home/work TMP=$ROOT/tmp SITE=$ROOT/site
mkdir -p "$WORK" "$TMP" "$SITE"
printf '<html><head><title>fixture</title></head><body><a href="/two.html">two</a></body></html>\n' > "$SITE/index.html"
printf '<html><head><title>two</title></head><body>two</body></html>\n' > "$SITE/two.html"

PORT=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -I -m http.server "$PORT" --bind 127.0.0.1 --directory "$SITE" >/dev/null 2>&1 &
SERVER=$!
for _ in $(seq 50); do
  python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$PORT" 2>/dev/null && break
  sleep 0.1
done

URL=http://127.0.0.1:$PORT/
echo "first map: azhaq $URL (HOME=$HOME_DIR, cwd=$WORK)"
code=0
(cd "$WORK" && env -i PATH="$PATH" HOME="$HOME_DIR" TMPDIR="$TMP" "$BIN" "$URL" -json) >"$ROOT/map.jsonl" 2>"$ROOT/summary.jsonl" || code=$?
elapsed=$SECONDS
echo "first map: ${elapsed}s from install start to first result (limit ${MAX}s)"

python3 -I - "$code" "$ROOT/map.jsonl" "$ROOT/summary.jsonl" "$HOME_DIR" "$TMP" "$URL" <<'PY'
import json, os, sys

code, mapf, sumf, home, tmp, url = sys.argv[1:]
bad = []

def rows(path):
    out = []
    for line in open(path, errors="replace"):
        try:
            v = json.loads(line)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out

summary = ([r for r in rows(sumf) if r.get("type") == "summary"] or [{}])[-1]
pages = [r for r in rows(mapf) if r.get("type") == "URL" and r.get("status") == 200]

if code != "0":
    bad.append(f"exit {code}, want 0")
if not summary:
    bad.append("no summary on stderr")
if not summary.get("requests", 0) > 0:
    bad.append(f"summary shows no requests sent (requests={summary.get('requests')})")
if not summary.get("counts", {}).get("pages", 0) >= 1 or not pages:
    bad.append("the map has no page row")
if url + "two.html" not in {r.get("key") for r in pages}:
    bad.append("the page the fixture links to is not in the map")

db = os.path.realpath(summary.get("db") or "/nonexistent")
work_runs = os.path.realpath(os.path.join(home, "work", ".azhaq", "runs"))
if not db.startswith(work_runs + os.sep):
    bad.append(f"the run folder is not under the temporary home: db={summary.get('db')}")

# Everything under home must be the run home of the working directory.
keep = os.path.join(home, "work", ".azhaq")
for d, dirs, files in os.walk(home):
    for n in dirs + files:
        p = os.path.join(d, n)
        if p != os.path.join(home, "work") and not (p == keep or p.startswith(keep + os.sep)):
            bad.append(f"written outside the run home: {p[len(home):]}")
leftover = os.listdir(tmp)
if leftover:
    bad.append("left in the temp directory: " + ", ".join(sorted(leftover)))

if bad:
    for b in bad:
        print("::error::install-first-map: " + b)
    sys.exit(1)
print(f"ok: exit 0, {summary['requests']} requests, {summary['counts']['pages']} pages, run folder {summary['db']}")
PY

if [ "$elapsed" -gt "$MAX" ]; then
  echo "::error::install-first-map: ${elapsed}s from install start to first result, over ${MAX}s"
  exit 1
fi
