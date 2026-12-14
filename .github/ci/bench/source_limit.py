#!/usr/bin/env python3
"""source_limit.py [--url TEMPLATE] [--calls N] [--poll SECONDS] [--poll-max SECONDS] DOMAIN [DOMAIN...]

Measures how many calls a keyless source takes in a row. For each DOMAIN, in
order and with no pause between domains, it calls back to back (the next call
starts when the previous one's body has been read) until --calls calls were
made or one is refused (HTTP 530, 429 or 403, or no connection). After a
refusal it asks again every --poll seconds until a call is accepted (HTTP 2xx)
or --poll-max seconds have passed, and prints how long that took.

One line per call: domain, call number in the domain and overall, start offset
in seconds since the first call, the status (or the error's class), the
seconds it took, the bytes read and the names the answer holds (an answer that
is not a JSON array of strings holds 0). A summary table follows.

TEMPLATE has one {domain} (or %s); the default is the URL azhaq's passive
source asks, from subfinder's subdomaincenter source (anonymous tier).
Exit 0 whenever the probe ran (a refusal is a result), 2 on a usage error.
"""
import argparse
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_URL = "https://api.subdomain.center/?domain={domain}&engine=cuttlefish"
REFUSED = (530, 429, 403)
DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
# No proxy: the probe must reach the host the way a run on the runner does.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Call:
    def __init__(self, domain, n, total, start, status, took, size, names, note, poll):
        self.domain, self.n, self.total, self.start = domain, n, total, start
        self.status, self.took, self.size, self.names = status, took, size, names
        self.note, self.poll = note, poll

    @property
    def end(self):
        return self.start + self.took

    @property
    def refused(self):
        return self.status in REFUSED or self.status == "connect"

    @property
    def accepted(self):
        return isinstance(self.status, int) and 200 <= self.status < 300

    def line(self):
        status = self.status if isinstance(self.status, int) else "error " + str(self.status)
        extra = " (%s)" % self.note if self.note else ""
        kind = "poll" if self.poll else "call"
        return "%s %s #%d (overall #%d) t=+%.1fs status=%s took=%.2fs bytes=%d names=%d%s" % (
            kind, self.domain, self.n, self.total, self.start, status, self.took, self.size,
            self.names, extra)


def count_names(body):
    """The number of names an answer holds, and a note when it is no array of strings."""
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return 0, "answer is not JSON"
    if not isinstance(data, list):
        return 0, "answer is not a JSON array"
    names = [x for x in data if isinstance(x, str)]
    if len(names) != len(data):
        return len(names), "array holds non-strings"
    return len(names), ""


def fetch(url, timeout):
    """(status, body, error class) of one GET; the status is None on a failure."""
    req = urllib.request.Request(url, headers={"User-Agent": "azhaq-source-limit", "Accept": "application/json"})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(), ""
    except urllib.error.HTTPError as e:
        try:
            body = e.read()
        except Exception:
            body = b""
        return e.code, body, ""
    except Exception as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return None, b"", "timeout"
        if isinstance(reason, (ConnectionError, socket.gaierror, OSError)):
            return None, b"", "connect"
        return None, b"", type(reason).__name__


class Probe:
    def __init__(self, template, calls, poll, poll_max, timeout=30.0, out=sys.stdout,
                 clock=time.monotonic, sleep=time.sleep):
        self.template, self.calls, self.poll, self.poll_max = template, calls, poll, poll_max
        self.timeout, self.out, self.clock, self.sleep = timeout, out, clock, sleep
        self.t0 = None
        self.total = 0
        self.all = []

    def say(self, s):
        print(s, file=self.out, flush=True)

    def call(self, domain, n, poll):
        url = self.template.replace("{domain}", urllib.parse.quote(domain)).replace("%s", urllib.parse.quote(domain))
        now = self.clock()
        if self.t0 is None:
            self.t0 = now
        status, body, err = fetch(url, self.timeout)
        took = self.clock() - now
        self.total += 1
        names, note = (count_names(body) if status is not None and 200 <= status < 300 else (0, ""))
        c = Call(domain, n, self.total, now - self.t0, status if status is not None else err,
                 took, len(body), names, note, poll)
        self.all.append(c)
        self.say(c.line())
        return c

    def domain(self, domain):
        """Calls one domain; its record: calls, refusal and recovery."""
        rec = {"domain": domain, "calls": [], "refused": None, "recovery": None, "polled": False}
        n = 0
        while n < self.calls:
            n += 1
            c = self.call(domain, n, False)
            rec["calls"].append(c)
            if c.refused:
                rec["refused"] = c
                break
        if rec["refused"]:
            first = rec["refused"]
            deadline = first.start + self.poll_max
            while True:
                self.sleep(self.poll)
                if self.clock() - self.t0 > deadline:
                    break
                n += 1
                c = self.call(domain, n, True)
                if c.accepted:
                    rec["recovery"] = c.start - first.start
                    break
            if rec["recovery"] is None:
                self.say("%s: no call accepted within %gs after the refusal" % (domain, self.poll_max))
            else:
                self.say("%s: a call was accepted %.1fs after the refused one" % (domain, rec["recovery"]))
        return rec

    def run(self, domains):
        recs = [self.domain(d) for d in domains]
        self.summary(recs)

    def summary(self, recs):
        self.say("")
        self.say("%-30s %8s %8s %8s %s" % ("domain", "accepted", "span(s)", "refused", "recovery"))
        row = "%-30s %8d %8.1f %8s %s"
        in_row = 0
        stopped = False
        for r in recs:
            ok = [c for c in r["calls"] if c.accepted]
            span = (ok[-1].end - ok[0].start) if ok else 0.0
            if r["recovery"] is not None:
                rec = "%.1fs" % r["recovery"]
            else:
                rec = "none within bound" if r["refused"] else "-"
            self.say(row % (r["domain"], len(ok), span, "yes" if r["refused"] else "no", rec))
            if not stopped:
                in_row += len(ok)
                stopped = r["refused"] is not None
        accepted = [c for c in self.all if c.accepted]
        gaps = [b.start - a.start for a, b in zip(accepted, accepted[1:])]
        shortest = "%.2fs" % min(gaps) if gaps else "n/a"
        first = "no refusal seen" if not stopped else "first refusal after them"
        self.say("overall: %d accepted calls in a row before the first refusal (%s); "
                 "shortest gap between two accepted calls, start to start: %s" % (in_row, first, shortest))


def main(argv=None, out=sys.stdout):
    p = argparse.ArgumentParser(description="measure how many calls a keyless source takes in a row")
    p.add_argument("--url", default=DEFAULT_URL, help="URL with one {domain} (or %%s); default: %(default)s")
    p.add_argument("--calls", type=int, default=30, help="calls per domain (default 30)")
    p.add_argument("--poll", type=float, default=15, help="seconds between asks after a refusal (default 15)")
    p.add_argument("--poll-max", type=float, default=600, help="seconds to ask for after a refusal (default 600)")
    p.add_argument("domains", nargs="+", metavar="DOMAIN")
    a = p.parse_args(argv)
    if a.calls < 1 or a.poll <= 0 or a.poll_max < 0:
        p.error("--calls must be at least 1, --poll above 0, --poll-max not below 0")
    if a.url.count("{domain}") + a.url.count("%s") != 1:
        p.error("--url needs exactly one {domain} (or %s)")
    for d in a.domains:
        if not DOMAIN_RE.match(d):
            p.error("not a domain: %r" % d)
    Probe(a.url, a.calls, a.poll, a.poll_max, out=out).run(a.domains)
    return 0


if __name__ == "__main__":
    sys.exit(main())
