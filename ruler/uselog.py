#!/usr/bin/env python3
"""uselog.py: when is another recon tool still needed?

  uselog.py install DIR [LOG]   makes DIR with one stand-in for each tool found
                                on this machine; put DIR first in the PATH of
                                whoever hunts (a person or an agent)
  uselog.py read LOG            what was called, on what, and whether azhaq had
                                looked at it before

A stand-in writes one JSON line to LOG (default ~/.azhaq-uses.jsonl): when, the
tool, its arguments, the targets in them, how long it ran, how much it said.
Then it is the tool itself: same output, same exit code. Nothing leaves the
machine. Values of headers, cookies and passwords are not written down.
"""
import collections
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time

TOOLS = """amass arjun assetfinder bbot dalfox dirb dirsearch dnsx feroxbuster ffuf gau gobuster gospider hakrawler
httprobe httpx katana kiterunner kr linkfinder masscan massdns meg naabu nikto nmap nuclei paramspider puredns reconftw
rustscan shuffledns subfinder tlsx uncover waybackurls wfuzz whatweb wpscan x8 zmap azhaq""".split()
SECRET = re.compile(r"(?i)^(--?(?:H|header|headers|cookie|b|auth|authorization|pass|password|token|api-?key|user|u(?=ser)))(=.*)?$")
HOST = re.compile(r"(?i)(?:https?://)?((?:\*\.)?(?:[a-z0-9_-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/\d{1,2}\b)?")
FILES = re.compile(r"(?i)\.(txt|json|jsonl|xml|yaml|yml|csv|html|log|lst|conf|sh|py|md|gz)$")


def clean(args):
    """The arguments without what may be a secret."""
    out, hide = [], False
    for a in args:
        m = SECRET.match(a)
        if hide and not a.startswith("-"):
            out.append("...")
        elif m:
            out.append(m[1] + ("=..." if m[2] else ""))
        else:
            out.append(re.sub(r"(?i)(//)[^/@\s]+@", r"\1...@", a))
        hide = bool(m) and not m[2]
    return out


def targets(args):
    return sorted({m[1].lower() for a in args for m in HOST.finditer(a) if not FILES.search(m[0]) and not os.path.exists(a)})


def run(tool, real, log, args):
    begin = time.time()
    said = 0
    if sys.stdout.isatty() or not sys.stdin.isatty() and tool == "azhaq":
        code = subprocess.run([real, *args]).returncode
        said = None
    else:
        p = subprocess.Popen([real, *args], stdout=subprocess.PIPE)
        n = [0]

        def copy():
            for b in iter(lambda: p.stdout.read1(65536), b""):
                n[0] += b.count(b"\n")
                sys.stdout.buffer.write(b)
                sys.stdout.buffer.flush()
        t = threading.Thread(target=copy)
        t.start()
        code = p.wait()
        t.join()
        said = n[0]
    shown = clean(args)
    try:
        with open(log, "a") as f:
            f.write(json.dumps({"at": int(begin), "tool": tool, "args": shown, "targets": targets(shown), "seconds": int(time.time() - begin), "lines": said, "code": code}) + "\n")
    except OSError:
        pass  # the work goes on without the log
    return code


def install(where, log="~/.azhaq-uses.jsonl"):
    where, log = os.path.abspath(os.path.expanduser(where)), os.path.abspath(os.path.expanduser(log))
    os.makedirs(where, exist_ok=True)
    path = os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep) if os.path.abspath(p) != where)
    made = []
    for t in TOOLS:
        real = shutil.which(t, path=path)
        if not real:
            continue
        f = os.path.join(where, t)
        with open(f, "w") as h:
            h.write("#!/bin/sh\nexec %s -I %s run %s %s %s \"$@\"\n" % tuple("'%s'" % x.replace("'", "'\\''") for x in (sys.executable, os.path.abspath(__file__), t, real, log)))
        os.chmod(f, os.stat(f).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        made.append(t)
    print("%d stand-ins in %s: %s\nlog: %s\nPATH=%s:$PATH" % (len(made), where, " ".join(made), log, where))


def under(target, by):
    return any(target == b.lstrip("*.") or target.endswith("." + b.lstrip("*.")) for b in by)


def read(log):
    seen, rows, after = {}, [], collections.Counter()
    with open(os.path.expanduser(log)) as f:
        for line in f:
            j = json.loads(line)
            if j["tool"] == "azhaq":
                for t in j["targets"]:
                    seen.setdefault(t, j["at"])
                continue
            had = [t for t in j["targets"] if under(t, seen)]
            rows.append((j, bool(had)))
            after[j["tool"]] += bool(had)
    print("%d calls of other tools, %d of them on what azhaq had looked at" % (len(rows), sum(h for _, h in rows)))
    for t, n in after.most_common():
        if n:
            print("  %-14s %d" % (t, n))
    for j, had in rows:
        if had:
            print(time.strftime("%Y-%m-%d %H:%M", time.localtime(j["at"])), j["tool"], " ".join(j["args"])[:150], "| %s lines, %ss" % (j["lines"], j["seconds"]))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["run"] and len(a) >= 4:
        sys.exit(run(a[1], a[2], a[3], a[4:]))
    elif a[:1] == ["install"] and len(a) in (2, 3):
        install(*a[1:])
    elif a[:1] == ["read"] and len(a) == 2:
        read(a[1])
    else:
        sys.exit(__doc__)
