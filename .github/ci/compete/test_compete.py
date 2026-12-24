import json
import os
import subprocess
import sys
import tempfile
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import counts  # noqa: E402
import rows  # noqa: E402


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Rows(unittest.TestCase):
    def test_names_by_tool(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x")
            # subfinder | dnsx: only a name with an answer, as dnsx prints it
            write(p, '{"host":"A.example.com","status_code":"NOERROR","a":["192.0.2.1"]}\n'
                     '{"host":"c.example.com","status_code":"NOERROR","cname":["x.example.net"]}\n'
                     '{"host":"empty.example.com","status_code":"NOERROR"}\n'
                     '{"host":"gone.example.com","status_code":"NXDOMAIN","a":["192.0.2.2"]}\n'
                     '{"host":"example.com","a":["192.0.2.3"]}\nnot json\n{"host":"other.org","a":["192.0.2.4"]}\n')
            self.assertEqual(rows.names("subfinder", p, "example.com"), {"a.example.com", "c.example.com"})
            # azhaq subs -live: only the rows a lookup confirmed
            write(p, '{"host":"a.example.com","tier":"dns","a":["192.0.2.1"]}\n{"host":"b.example.com","tier":"http"}\n'
                     '{"host":"c.example.com","tier":"candidate"}\n{"host":"d.example.com","unverified":true}\n'
                     '{"host":"e.example.com"}\n')
            self.assertEqual(rows.names("azhaq-subs", p, "example.com"), {"a.example.com", "b.example.com"})
            write(p, "*.b.example.com\nc.example.com.\nexample.com\n")
            self.assertEqual(rows.names("assetfinder", p, "example.com"), {"b.example.com", "c.example.com"})
            write(p, '{"type":"DNS_NAME","data":"d.example.com"}\n{"type":"URL","data":"http://e.example.com/"}\n'
                     '{"type":"DNS_NAME_UNRESOLVED","data":"f.example.com"}\n')
            self.assertEqual(rows.names("bbot", p, "example.com"), {"d.example.com", "f.example.com"})
            write(p, "found g.example.com via x.example.org and notexample.com\n")
            self.assertEqual(rows.names("other", p, "example.com"), {"g.example.com"})

    def test_urls_normalized(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x")
            write(p, "https://A.example.com:443/p?b=2&a=1#frag\nhttp://a.example.com/p?a=1&b=2\n"
                     "http://a.example.com:8080/\nhttps://evil.org/?u=http://x.example.com/\n")
            self.assertEqual(rows.urls("gau", p, "example.com"),
                             {"a.example.com/p?a=1&b=2", "a.example.com:8080/"})


class PassivePool(unittest.TestCase):
    def test_names_comparison(self):
        from passive_pool import compare_names
        ref = dict(seconds=10, max_peak_mb=5, reported=250, confirmed=200, runs=2, failed_runs=0)
        ours = dict(ref, seconds=19, max_peak_mb=9)
        summary = dict(names={"azhaq-subs": ours, "subfinder": ref}, domains=2, unverified_domains=[])
        self.assertTrue(all(compare_names(summary, [(95, 100), (105, 100)]).values()))
        for row in (ours, ref):
            for metric in ("seconds", "max_peak_mb"):
                original = row.pop(metric)
                self.assertEqual(compare_names(summary, [(100, 100)] * 2), {"complete": False})
                for invalid in (0, None, -1, float("nan")):
                    row[metric] = invalid
                    self.assertEqual(compare_names(summary, [(100, 100)] * 2), {"complete": False})
                row[metric] = original
        ours.update(seconds=20, max_peak_mb=10, reported=251)
        result = compare_names(summary, [(94, 100), (106, 100)])
        self.assertTrue(result.pop("complete"))
        self.assertFalse(any(result.values()))
        summary["unverified_domains"].append("private")
        self.assertEqual(compare_names(summary, [(200, 200)]), {"complete": False})

    def test_each_bar_fails_alone(self):
        from passive_pool import compare_names
        ref = dict(seconds=10, max_peak_mb=5, reported=250, confirmed=200, runs=2, failed_runs=0)
        ours = dict(ref)
        summary = dict(names={"azhaq-subs": ours, "subfinder": ref}, domains=2, unverified_domains=[])
        pairs = [(95, 100), (100, 100)]
        self.assertEqual(compare_names(summary, pairs), dict(complete=True, confirmed=True, unverified_share=True,
                                                             time=True, memory=True))
        # one domain under 0.95 of the reference's count
        self.assertEqual([k for k, v in compare_names(summary, [(94, 100), (100, 100)]).items() if not v], ["confirmed"])
        # a larger unverified share: 190 of 250 confirmed against 200 of 250
        ours["confirmed"] = 190
        self.assertEqual([k for k, v in compare_names(summary, pairs).items() if not v], ["unverified_share"])
        ours["confirmed"] = 200
        # 2 times the reference's time or memory is a miss, a hair under is not
        ours["seconds"] = 20
        self.assertEqual([k for k, v in compare_names(summary, pairs).items() if not v], ["time"])
        ours["seconds"] = 19.9
        ours["max_peak_mb"] = 10
        self.assertEqual([k for k, v in compare_names(summary, pairs).items() if not v], ["memory"])
        ours["max_peak_mb"] = 9.9
        self.assertTrue(all(compare_names(summary, pairs).values()))

    def test_comparison_is_required_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            domains = ["one.example", "two.example"]
            path = os.path.join(d, "domains.txt")
            write(path, "\n".join(domains))
            tools = ("azhaq-subs", "subfinder")
            data = {"names": {}, "urls": {}, "measure": {}}
            for tool in tools:
                data["names"][tool] = {domain: ["a." + domain, "b." + domain] for domain in domains}
                data["measure"][tool] = {domain: dict(seconds=3, peak_mb=9, exit=0, timed_out=False)
                                         for domain in domains}
            for domain in domains:
                write(os.path.join(d, "verified", domain + ".jsonl"),
                      "".join(json.dumps(dict(host=h, a=["192.0.2.1"])) + "\n"
                              for h in data["names"]["subfinder"][domain]))

            def grade(code, *flags):
                write(os.path.join(d, "sets.json"), json.dumps(data))
                result = subprocess.run([sys.executable, "-I", os.path.join(here, "passive_pool.py"),
                                         "grade", *flags, d, path], capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stderr)
                self.last = result.stdout
                with open(os.path.join(d, "summary.json")) as f:
                    return json.load(f)["comparison"]

            self.assertTrue(grade(0)["confirmed"])
            names = data["names"]["azhaq-subs"][domains[0]]
            missing = names.pop()
            self.assertFalse(grade(1)["confirmed"])
            # the table, the missed bar and the summary are there before the failure
            self.assertIn("subfinder|dnsx", self.last)
            self.assertIn("azhaq -live", self.last)
            self.assertIn("bars missed: confirmed", self.last)
            self.assertFalse(grade(0, "--table-only")["confirmed"])
            self.assertNotIn("bars missed", self.last)
            names.append(missing)
            sample = data["measure"]["azhaq-subs"][domains[0]]
            sample["peak_mb"] = 0
            self.assertFalse(grade(1)["complete"])
            sample["peak_mb"] = 9
            del sample["seconds"]
            self.assertFalse(grade(1)["complete"])

    def test_pool_and_grade(self):
        with tempfile.TemporaryDirectory() as d:
            res, out = os.path.join(d, "res"), os.path.join(d, "out")
            doms = os.path.join(d, "domains.txt")
            write(doms, "# comment\nexample.com\n")
            m = {"exit": 0, "timed_out": False, "seconds": 3.0, "peak_mb": 10.0}
            write(os.path.join(res, "subfinder", "example.com.raw"),
                  '{"host":"a.example.com","status_code":"NOERROR","a":["1.2.3.4"]}\n'
                  '{"host":"stale.example.com","status_code":"NOERROR","a":["5.6.7.8"]}\n'
                  '{"host":"dead.example.com","status_code":"NXDOMAIN"}\n')
            write(os.path.join(res, "subfinder", "example.com.measure.json"), json.dumps(m))
            write(os.path.join(res, "azhaq-subs", "example.com.raw"),
                  '{"host":"a.example.com","tier":"dns"}\n{"host":"b.example.com","tier":"dns"}\n{"host":"c.example.com","tier":"candidate"}\n')
            write(os.path.join(res, "azhaq-subs", "example.com.measure.json"), json.dumps(dict(m, exit=3)))
            write(os.path.join(res, "gau", "example.com.raw"), "https://a.example.com/x\n")
            write(os.path.join(res, "azhaq-urls", "example.com.raw"), "https://a.example.com/x\nhttps://a.example.com/y\n")
            script = os.path.join(here, "passive_pool.py")
            subprocess.run([sys.executable, "-I", script, "pool", res, doms, out], check=True)
            with open(os.path.join(out, "pool", "example.com.txt")) as f:
                self.assertEqual(f.read().split(), ["a.example.com", "b.example.com", "stale.example.com"])
            write(os.path.join(out, "verified", "example.com.jsonl"),
                  '{"host":"a.example.com","a":["1.2.3.4"]}\n{"host":"b.example.com","cname":["x.net"]}\n')
            r = subprocess.run([sys.executable, "-I", script, "grade", out, doms], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)  # azhaq's run failed (exit 3): the bars cannot be judged
            self.assertIn("azhaq -live", r.stdout)
            subprocess.run([sys.executable, "-I", script, "grade", "--table-only", out, doms], check=True, capture_output=True)
            with open(os.path.join(out, "summary.json")) as f:
                s = json.load(f)
            public = counts.counts("passive", s)
            self.assertNotIn("example.com", json.dumps(public))
            self.assertEqual(public["names"]["azhaq-subs"]["per_domain"], [2])
            self.assertEqual((public["names"]["subfinder"]["unverified_share"], public["names"]["azhaq-subs"]["unverified_share"]), (0.5, 0.0))
            sf, az = s["names"]["subfinder"], s["names"]["azhaq-subs"]
            self.assertEqual((sf["reported"], sf["confirmed"], sf["recall"], sf["precision"]), (2, 1, 0.5, 0.5))
            self.assertEqual((az["confirmed"], az["recall"], az["unique_confirmed"], az["failed_runs"]), (2, 1.0, 1, 1))
            self.assertEqual(s["urls"]["azhaq-urls"]["pool_share"], 1.0)
            self.assertEqual(s["urls"]["gau"]["unique"], 0)
            verified = os.path.join(out, "verified", "example.com.jsonl")
            for path, data in ((verified + ".failed", "124"), (verified, "")):
                write(path, data)
                subprocess.run([sys.executable, "-I", script, "grade", "--table-only", out, doms], check=True, capture_output=True)
                with open(os.path.join(out, "summary.json")) as f:
                    public = counts.counts("passive", json.load(f))
                for name in ("azhaq-subs", "subfinder"):
                    self.assertEqual(public["names"][name]["per_domain"], [None])
                os.remove(path)


KEY = {"estates": [{"index": 1, "domain": "acme.test", "ns": [{"host": "ns1.acme.test", "address": "127.9.9.2"}], "wildcard": None,
                    "hosts": [
                        {"kind": "service", "host": "ci.acme.test", "address": "127.9.9.10", "vhost": False, "dns_visible": True, "env": "e1",
                         "product": "Jenkins", "version": "2.441", "cve": ["CVE-2024-23897"], "category": "ci", "vulnerable": True,
                         "summary": "", "ports": [{"port": 8080, "protocol": "http", "transport": "tcp", "primary": True}]},
                        {"kind": "service", "host": "db.acme.test", "address": "127.9.9.11", "vhost": False, "dns_visible": True, "env": "e2",
                         "product": "Redis", "version": "5.0.7", "cve": [], "category": "db", "vulnerable": True,
                         "summary": "", "ports": [{"port": 6379, "protocol": "redis", "transport": "tcp", "primary": True}]},
                        {"kind": "service", "host": "wiki.acme.test", "address": "127.9.9.1", "vhost": True, "dns_visible": False, "env": "e3",
                         "product": "Confluence", "version": "7.13", "cve": [], "category": "web", "vulnerable": True,
                         "summary": "", "ports": [{"port": 80, "protocol": "http", "primary": True, "via": "reverse proxy"}]},
                        {"kind": "infra", "host": "www.acme.test", "address": "127.9.9.1", "product": "nginx", "version": "", "cve": [],
                         "category": "infra", "vulnerable": False, "summary": "", "aliases": ["acme.test"],
                         "ports": [{"port": 80, "protocol": "http", "primary": True}]}]}]}

NMAP = """<?xml version="1.0"?><nmaprun><host endtime="1764600060"><address addr="127.9.9.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store" version="5.0.7"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>"""


class Estate(unittest.TestCase):
    def test_rows_and_grade(self):
        import estate_rows
        with tempfile.TemporaryDirectory() as d:
            start = 1764600000
            out = os.path.join(d, "out")
            write(os.path.join(out, "group.json"), json.dumps({"group": "stack", "start": start}))
            m = {"exit": 0, "timed_out": False, "seconds": 30, "peak_mb": 5, "end": start + 30}
            s1 = os.path.join(out, "names-dnsx")
            write(os.path.join(s1, "names.jsonl"), '{"host":"ci.acme.test","a":["127.9.9.10"]}\n{"host":"junk.acme.test"}\n')
            write(os.path.join(s1, "step.measure.json"), json.dumps(m))
            estate_rows.main([s1, "names", str(start)])
            s2 = os.path.join(out, "services-nmap")
            write(os.path.join(s2, "nmap-127.9.9.11.xml"), NMAP)
            write(os.path.join(s2, "step.measure.json"), json.dumps(dict(m, end=start + 90)))
            estate_rows.main([s2, "nmap", str(start)])
            s3 = os.path.join(out, "vulns-nuclei")
            write(os.path.join(s3, "nuclei.jsonl"), json.dumps({
                "template-id": "CVE-2024-23897", "info": {"name": "Jenkins file read", "severity": "critical",
                                                          "classification": {"cve-id": ["cve-2024-23897"]}},
                "matched-at": "http://ci.acme.test:8080/cli", "timestamp": "2025-12-01T14:41:00.123456789Z"}) + "\n")
            write(os.path.join(s3, "step.measure.json"), json.dumps(dict(m, end=start + 120)))
            estate_rows.main([s3, "nuclei", str(start)])
            with open(os.path.join(s2, "graded", "leads.jsonl")) as f:
                lead = json.loads(f.readline())
            self.assertEqual((lead["host"], lead["port"], lead["time"]), ("127.9.9.11", 6379, "2025-12-01T14:41:00Z"))
            kp = os.path.join(d, "key.json")
            write(kp, json.dumps(KEY))
            r = subprocess.run([sys.executable, "-I", os.path.join(here, "estate_grade.py"), kp, out],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "summary.json")) as f:
                s = json.load(f)
            g = s["group_total"]
            self.assertEqual(g["vulns"]["identified"], 2)
            self.assertEqual(g["vulns"]["strong"], 1)
            self.assertEqual(g["first_s"], 60)
            self.assertEqual(g["names"]["visible"], [1, 4])
            self.assertEqual(g["names"]["hidden"], [0, 1])
            self.assertEqual(g["names"]["not_in_key"], 1)
            self.assertEqual(s["steps"]["names-dnsx"]["surface"]["hosts"][0], 1)


class Sites(unittest.TestCase):
    def test_pool_and_grade(self):
        import sites_pool
        with tempfile.TemporaryDirectory() as d:
            m = json.dumps({"exit": 0, "timed_out": False, "seconds": 5, "peak_mb": 9})
            write(os.path.join(d, "katana", "step.measure.json"), m)
            write(os.path.join(d, "katana", "crawl.jsonl"),
                  '{"request":{"endpoint":"http://t.example:80/a?x=1"}}\n{"request":{"endpoint":"http://t.example/app.js"}}\n'
                  '{"request":{"endpoint":"http://other.example/z"}}\n')
            write(os.path.join(d, "ffuf", "step.measure.json"), m)
            write(os.path.join(d, "ffuf", "ffuf.json"), '{"commandline":"ffuf -u http://t.example/FUZZ","results":[{"url":"http://t.example/admin"},{"url":"http://t.example/a"}]}')
            write(os.path.join(d, "arjun", "step.measure.json"), m)
            write(os.path.join(d, "arjun", "params.json"), '{"http://t.example/a": {"method": "GET", "params": ["debug", "x"]}}')
            write(os.path.join(d, "azhaq-run", "step.measure.json"), m)
            write(os.path.join(d, "azhaq-run", "urls.txt"), "http://t.example/a\n")
            write(os.path.join(d, "azhaq-run", "ws.db.ledger.jsonl"), '{"target":"http://t.example/probed"}\n')
            sites_pool.cmd_pool(d, "http://t.example/")
            with open(os.path.join(d, "pool.json")) as f:
                pool = json.load(f)
            self.assertEqual(pool["tools"]["katana"]["routes"], ["t.example:80/a"])
            self.assertEqual(pool["tools"]["ffuf"]["routes"], ["t.example:80/a", "t.example:80/admin"])
            self.assertEqual(pool["tools"]["azhaq-run"]["routes"], ["t.example:80/a"])  # its ledger is not what it reports
            self.assertEqual(sorted(map(tuple, pool["tools"]["arjun"]["params"])), [("t.example:80/a", "debug"), ("t.example:80/a", "x")])
            write(os.path.join(d, "verified.json"), json.dumps({"asked": 2, "pooled": 2, "routes": {
                "t.example:80/a": {"confirmed": True}, "t.example:80/admin": {"confirmed": False}}}))
            sites_pool.cmd_grade(d, "http://t.example/")
            with open(os.path.join(d, "summary.json")) as f:
                s = json.load(f)
            self.assertEqual((s["tools"]["ffuf"]["recall"], s["tools"]["ffuf"]["precision"]), (1.0, 0.5))
            public = counts.counts("sites", s)
            self.assertEqual((public["matched_routes"], public["reference_routes"]), (1, 1))
            self.assertNotIn("t.example", json.dumps(public))
            self.assertEqual(s["tools"]["katana"]["params"], 1)


class PublicCounts(unittest.TestCase):
    def test_whitelist(self):
        summary = {"group_total": {"measure": {"seconds": 42}, "vulns": {"of": 3, "identified": 1},
                                   "surface": {k: [2, 3] for k in ("hosts", "ports", "services")}},
                   "ident": {"product": 2, "version": 1, "named": ["private"]}}
        out = counts.counts("estate", summary)
        self.assertEqual((out["product"], out["version"]), (2, 1))
        self.assertNotIn("private", json.dumps(out))
        summary["ident"]["product"] = "private"
        with self.assertRaises(ValueError):
            counts.counts("estate", summary)


class ContainerPeak(unittest.TestCase):
    def test_the_containers_own_peak_or_none(self):
        import container_peak
        for text, want in (("536870912\n", 512.0), (None, None), ("", None)):
            with tempfile.TemporaryDirectory() as d:
                measure = os.path.join(d, "step.measure.json")
                with open(measure, "w") as f:
                    json.dump({"exit": 0, "seconds": 9.5, "peak_mb": 12.4, "cpu_seconds": 0.1}, f)
                if text is not None:
                    with open(os.path.join(d, "memory.peak"), "w") as f:
                        f.write(text)
                container_peak.fix(d)
                with open(measure) as f:
                    got = json.load(f)
                self.assertEqual((got["peak_mb"], got["cpu_seconds"], got["seconds"]), (want, None, 9.5))


class Wildcards(unittest.TestCase):
    def test_wildcard_answers_left_out(self):
        with tempfile.TemporaryDirectory() as d:
            r, w = os.path.join(d, "r.jsonl"), os.path.join(d, "w.jsonl")
            write(r, '{"host":"a.x.com","a":["1.1.1.1"]}\n{"host":"b.dev.x.com","a":["9.9.9.9"]}\n'
                     '{"host":"c.dev.x.com","a":["5.5.5.5"]}\n{"host":"d.x.com","status_code":"NXDOMAIN"}\n')
            script = os.path.join(here, "wildcards.py")
            p = subprocess.run([sys.executable, "-I", script, "probes", r, "x.com"], check=True, capture_output=True, text=True)
            zones = sorted(x.split(".", 1)[1] for x in p.stdout.split())
            self.assertEqual(zones, ["dev.x.com", "dev.x.com", "x.com", "x.com"])
            write(w, '{"host":"azqaaaa.dev.x.com","a":["9.9.9.9"]}\n')
            k = subprocess.run([sys.executable, "-I", script, "keep", r, w], check=True, capture_output=True, text=True)
            self.assertEqual(k.stdout.split(), ["a.x.com", "c.dev.x.com"])


class Templates(unittest.TestCase):
    def test_only_reading_templates(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "a.yaml"), "id: a\ninfo:\n  tags: tech,nginx\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}']\n")
            write(os.path.join(d, "b.yaml"), "id: b\ninfo:\n  tags: panel\nhttp:\n  - method: POST\n    path: ['{{BaseURL}}/api']\n")
            write(os.path.join(d, "c.yaml"), "id: c\ninfo:\n  tags: exposure\nhttp:\n  - raw:\n      - |\n        PUT /x HTTP/1.1\n")
            write(os.path.join(d, "d.yaml"), "id: d\ninfo:\n  tags: exposure,intrusive\nhttp:\n  - method: GET\n")
            write(os.path.join(d, "e.yaml"), "id: e\ninfo:\n  tags: cve\nhttp:\n  - method: GET\n")
            write(os.path.join(d, "f.yaml"), "id: f\ninfo:\n  tags: tech\njavascript:\n  - code: x\n")
            r = subprocess.run([sys.executable, "-I", os.path.join(here, "get_templates.py"), d, "tech,exposure,panel"],
                               check=True, capture_output=True, text=True)
            self.assertEqual([os.path.basename(x) for x in r.stdout.split()], ["a.yaml"])


if __name__ == "__main__":
    unittest.main()
