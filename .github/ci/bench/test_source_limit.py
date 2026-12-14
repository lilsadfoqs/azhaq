"""Tests for the source-limit probe: a stand-in server on 127.0.0.1, no other host.
    python3 -m unittest discover -s .github/ci/bench
"""
import http.server
import io
import json
import os
import re
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import source_limit  # noqa: E402


class Server:
    """Answers per call: handler(n, path) -> (status, body bytes); n counts calls from 1."""

    def __init__(self, handler):
        outer = self
        self.n = 0
        self.lock = threading.Lock()
        self.paths = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with outer.lock:
                    outer.n += 1
                    n = outer.n
                    outer.paths.append(self.path)
                status, body = handler(n, self.path)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d/?domain={domain}" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


def probe(url, *args):
    out = io.StringIO()
    rc = source_limit.main(["--url", url, *args], out=out)
    return rc, out.getvalue()


NAMES = json.dumps(["a.example.com", "b.example.com"]).encode()


class ProbeTest(unittest.TestCase):
    def test_no_refusal(self):
        with Server(lambda n, p: (200, NAMES)) as s:
            rc, out = probe(s.url, "--calls", "5", "example.com")
        self.assertEqual(rc, 0)
        self.assertEqual(s.n, 5)
        self.assertEqual(len(re.findall(r"^call example.com #\d \(overall #\d\) ", out, re.M)), 5)
        self.assertIn("status=200", out)
        self.assertIn("names=2", out)
        self.assertRegex(out, r"example\.com +5 .* no +-")
        self.assertIn("overall: 5 accepted calls in a row before the first refusal (no refusal seen)", out)
        self.assertIn("domain=example.com", s.paths[0])

    def test_refusal_and_recovery(self):
        start = {}

        def h(n, path):
            if n == 4:
                start["t"] = time.monotonic()
            if n >= 4 and time.monotonic() - start["t"] < 2:
                return 530, b"busy"
            return 200, NAMES

        with Server(h) as s:
            rc, out = probe(s.url, "--calls", "10", "--poll", "1", "example.com")
        self.assertEqual(rc, 0)
        self.assertIn("status=530", out)
        self.assertEqual(len(re.findall(r"^call ", out, re.M)), 4)
        m = re.search(r"a call was accepted ([\d.]+)s after", out)
        self.assertTrue(m, out)
        self.assertTrue(1 <= float(m.group(1)) <= 6, out)
        self.assertRegex(out, r"example\.com +3 .* yes +[\d.]+s")
        self.assertIn("overall: 3 accepted calls in a row", out)

    def test_no_recovery_within_bound(self):
        with Server(lambda n, p: (200, NAMES) if n == 1 else (429, b"")) as s:
            rc, out = probe(s.url, "--poll", "0.2", "--poll-max", "0.5", "example.com")
        self.assertEqual(rc, 0)
        self.assertIn("no call accepted within 0.5s", out)
        self.assertIn("none within bound", out)

    def test_not_an_array_counts_zero(self):
        for body, note in ((b'{"a": 1}', "not a JSON array"), (b"<html>", "not JSON")):
            with Server(lambda n, p, b=body: (200, b)) as s:
                rc, out = probe(s.url, "--calls", "1", "example.com")
            self.assertEqual(rc, 0)
            self.assertIn("names=0 (answer is %s)" % note, out)

    def test_two_domains_back_to_back(self):
        with Server(lambda n, p: (200, NAMES)) as s:
            rc, out = probe(s.url, "--calls", "2", "example.com", "example.org")
        self.assertEqual(rc, 0)
        self.assertEqual([re.search(r"domain=(\S+?)(&|$)", p).group(1) for p in s.paths],
                         ["example.com"] * 2 + ["example.org"] * 2)
        lines = re.findall(r"^call (\S+) #(\d) \(overall #(\d)\) t=\+([\d.]+)s .* took=([\d.]+)s", out, re.M)
        self.assertEqual([(d, n, t) for d, n, t, _, _ in lines],
                         [("example.com", "1", "1"), ("example.com", "2", "2"),
                          ("example.org", "1", "3"), ("example.org", "2", "4")])
        offs = [(float(o), float(k)) for _, _, _, o, k in lines]
        # the third call starts when the second ended: no pause between domains
        self.assertLess(offs[2][0] - (offs[1][0] + offs[1][1]), 0.5)

    def test_connect_failure_is_a_refusal(self):
        with Server(lambda n, p: (200, NAMES)) as s:
            url = s.url
        rc, out = probe(url, "--poll", "0.2", "--poll-max", "0.3", "example.com")
        self.assertEqual(rc, 0)
        self.assertIn("status=error connect", out)
        self.assertIn("none within bound", out)


class UsageTest(unittest.TestCase):
    def usage(self, *args):
        with self.assertRaises(SystemExit) as cm:
            source_limit.main(list(args), out=io.StringIO())
        self.assertEqual(cm.exception.code, 2)

    def test_usage_errors(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            self.usage()
            self.usage("--url", "http://127.0.0.1/", "example.com")
            self.usage("--calls", "0", "example.com")
            self.usage("bad domain;rm")


if __name__ == "__main__":
    unittest.main()
