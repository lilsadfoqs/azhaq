#!/usr/bin/env python3
"""get_templates.py DIR TAGS: prints the nuclei templates under DIR that carry
one of TAGS (comma separated) and only read: HTTP templates whose every request
is a GET or HEAD, none tagged intrusive, fuzz or dos, none using a headless
browser, code, JavaScript or another protocol. For the shared test sites,
which are mapped GET only.
"""
import os
import re
import sys

WRITE = re.compile(r"^\s*(-\s*)?method:\s*['\"]?(POST|PUT|PATCH|DELETE|CONNECT|OPTIONS|TRACE)\b"
                   r"|^\s*(POST|PUT|PATCH|DELETE|CONNECT|OPTIONS|TRACE)\s+\S*\s+HTTP/", re.M | re.I)
OTHER = re.compile(r"^(headless|code|javascript|network|tcp|dns|ssl|file|websocket|whois|flow):", re.M)
HTTP = re.compile(r"^(http|requests):", re.M)
TAGS = re.compile(r"^\s+tags:\s*(.+)$", re.M)
DENY = {"intrusive", "fuzz", "fuzzing", "dos", "bruteforce", "default-login"}


def tags_of(text):
    m = TAGS.search(text)
    if not m:
        return set()
    return {t.strip().strip("'\"").lower() for t in m.group(1).split(",") if t.strip()}


def main(argv):
    root, want = argv[0], {t.strip().lower() for t in argv[1].split(",") if t.strip()}
    n = 0
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        for f in sorted(files):
            if not f.endswith(".yaml"):
                continue
            p = os.path.join(d, f)
            try:
                with open(p, errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            tags = tags_of(text)
            if not (tags & want) or tags & DENY:
                continue
            if not HTTP.search(text) or OTHER.search(text) or WRITE.search(text):
                continue
            print(p)
            n += 1
    print("get_templates.py: %d templates" % n, file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
