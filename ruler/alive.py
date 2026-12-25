#!/usr/bin/env python3
"""alive.py: does what is measured survive it?

  alive.py before FILE          the containers that run, before
  alive.py after FILE DIR URL   DIR/died.json: which of them do not any more, and
                                DIR/died-N.log what they said last. They are
                                started again, for the check of what was found.
"""
import collections
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request


# What a log may say of a death without a word of the application itself.
SIGNS = """URIError|TypeError|RangeError|SyntaxError|ReferenceError|AssertionError|ERR_[A-Z_]+|EMFILE|ENFILE|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EPIPE|ENOENT|EACCES|EISDIR|ENOTDIR|ENAMETOOLONG|ENOSPC
heap out of memory|[Uu]nhandled ?(?:Promise ?)?[Rr]ejection|[Uu]ncaught ?[Ee]xception|panic:|nil pointer|concurrent map|fatal error|[Ss]egmentation fault|SIG[A-Z]{3,5}|OutOfMemory|StackOverflow
too many open files|[Tt]oo many (?:connections|clients)|database is locked|Traceback|MemoryError|RecursionError|Unicode\\w*Error|KeyError|ValueError|[Mm]alformed|[Ii]nvalid (?:URL|character|header|argument)|[Cc]annot read propert(?:y|ies)|is not a function"""


def signs(text):
    return dict(collections.Counter(re.findall("|".join(SIGNS.split("\n")), text)).most_common(8))


def docker(*a):
    return subprocess.run(["docker", *a], capture_output=True, text=True).stdout


def state():
    ids = docker("ps", "-aq", "--no-trunc").split()
    return {x["Id"]: x for x in json.loads(docker("inspect", *ids))} if ids else {}


def answers(url):
    try:
        urllib.request.urlopen(url, timeout=20).close()
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False
    return True


def after(was, out, url):
    with open(was) as f:
        old = json.load(f)
    now, died = state(), []
    for i, began in old.items():
        x = now.get(i)
        if not x or not x["State"]["Running"]:
            s = x["State"] if x else {}
            log = subprocess.run(["docker", "logs", "--tail", "120", "--timestamps", i], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace").stdout
            died.append({"code": s.get("ExitCode"), "oom": s.get("OOMKilled"), "says": signs("\n".join(log.splitlines()[-40:]))})
            with open(os.path.join(out, "died-%d.log" % len(died)), "w") as f:
                f.write((x or {}).get("Name", "") + "\n" + log)
            docker("start", i)
        elif x["State"]["StartedAt"] != began:
            died.append({"code": "started again by itself", "oom": x["State"]["OOMKilled"]})
    silent = not died and url != "-" and not answers(url)
    if silent:  # it runs and says nothing
        for i in old:
            docker("restart", "-t", "5", i)
    end = time.time() + 240
    while (died or silent) and url != "-" and time.time() < end and not answers(url):
        time.sleep(3)
    with open(os.path.join(out, "died.json"), "w") as f:
        json.dump({"died": len(died), "silent": silent, "how": died, "of": len(old), "back": url == "-" or answers(url)}, f)


def died(facts):
    """What to count, by the facts that lie beside it."""
    p = os.path.join(os.path.dirname(os.path.abspath(facts)), "died.json")
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return json.load(f)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["before"]:
        with open(a[1], "w") as fh:
            json.dump({i: x["State"]["StartedAt"] for i, x in state().items() if x["State"]["Running"]}, fh)
    elif a[:1] == ["after"]:
        after(*a[1:])
    else:
        sys.exit(__doc__)
