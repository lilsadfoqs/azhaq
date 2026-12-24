#!/usr/bin/env python3
"""apps.py: web applications the ruler starts by itself, from Vulhub.

  apps.py make CATALOG    writes apps.json from the old catalog (done once)
  apps.py up SLOT DIR     starts the application of SLOT and prints its address
  apps.py open SLOT       exit 0 when what is missed in SLOT may be read

The order is that of a hash, one application per family. Slots 0 to 11 and 20
to 39 are the check set: their names, routes and misses are never printed or
published in the clear, only counts. The others are open.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def is_open(slot):
    return 12 <= slot <= 19 or slot >= 40


def make(catalog):
    with open(catalog) as f:
        c = json.load(f)
    apps = []
    for e in c["entries"]:
        p = e["probe"]
        if p.get("kind") == "http" and p.get("scheme", "http") == "http" and e["smoke"].get("ok") and any(
                x["protocol"] == "http" and x["host_port"] == p["port"] for x in e["ports"]):
            apps.append({"id": e["id"], "family": e["family"], "path": e["path"], "port": p["port"],
                         "ready": p.get("path", "/"), "below": p.get("status_below", 500), "wait": e["ready_s"]})
    apps.sort(key=lambda a: hashlib.sha256(("ruler:" + a["id"]).encode()).hexdigest())
    seen, one = set(), []
    for a in apps:
        if a["family"] not in seen:
            seen.add(a["family"])
            one.append(a)
    with open(os.path.join(HERE, "apps.json"), "w") as f:
        json.dump({"commit": c["vulhub"]["commit"], "apps": one}, f, indent=0)
    print(len(one))


def up(slot, where):
    with open(os.path.join(HERE, "apps.json")) as f:
        doc = json.load(f)
    a = doc["apps"][slot]

    def sh(*cmd, **kw):
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
    sh("git", "init", "-q", where)
    sh("git", "-C", where, "remote", "add", "origin", "https://github.com/vulhub/vulhub.git")
    sh("git", "-C", where, "sparse-checkout", "set", a["path"])
    sh("git", "-C", where, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", doc["commit"])
    sh("git", "-C", where, "checkout", "-q", "FETCH_HEAD")
    for _ in range(3):
        try:
            sh("docker", "compose", "-p", "app", "up", "-d", cwd=os.path.join(where, a["path"]))
            break
        except subprocess.CalledProcessError:
            time.sleep(20)
    url, end = "http://127.0.0.1:%d" % a["port"], time.time() + a["wait"] + 180
    while time.time() < end:
        try:
            status = urllib.request.urlopen(url + a["ready"], timeout=5).status
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception:  # noqa: BLE001 - not up yet
            status = 999
        if status < a["below"]:
            print(url + "/")
            return
        time.sleep(3)
    sys.exit("slot %d did not start" % slot)


if __name__ == "__main__":
    if sys.argv[1:2] == ["make"]:
        make(sys.argv[2])
    elif sys.argv[1:2] == ["open"]:
        sys.exit(0 if is_open(int(sys.argv[2])) else 1)
    elif sys.argv[1:2] == ["up"]:
        up(int(sys.argv[2]), sys.argv[3])
    else:
        sys.exit(__doc__)
