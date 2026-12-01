import json
import os
import subprocess
import sys
import tempfile
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import rows  # noqa: E402


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Rows(unittest.TestCase):
    def test_names_by_tool(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x")
            write(p, '{"host":"A.example.com","source":"crtsh"}\n{"host":"example.com"}\nnot json\n{"host":"other.org"}\n')
            self.assertEqual(rows.names("subfinder", p, "example.com"), {"a.example.com"})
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
    def test_pool_and_grade(self):
        with tempfile.TemporaryDirectory() as d:
            res, out = os.path.join(d, "res"), os.path.join(d, "out")
            doms = os.path.join(d, "domains.txt")
            write(doms, "# comment\nexample.com\n")
            m = {"exit": 0, "timed_out": False, "seconds": 3.0, "peak_mb": 10.0}
            write(os.path.join(res, "subfinder", "example.com.raw"),
                  '{"host":"a.example.com"}\n{"host":"dead.example.com"}\n')
            write(os.path.join(res, "subfinder", "example.com.measure.json"), json.dumps(m))
            write(os.path.join(res, "azhaq-subs", "example.com.raw"), '{"host":"a.example.com"}\n{"host":"b.example.com"}\n')
            write(os.path.join(res, "azhaq-subs", "example.com.measure.json"), json.dumps(dict(m, exit=3)))
            write(os.path.join(res, "gau", "example.com.raw"), "https://a.example.com/x\n")
            write(os.path.join(res, "azhaq-urls", "example.com.raw"), "https://a.example.com/x\nhttps://a.example.com/y\n")
            script = os.path.join(here, "passive_pool.py")
            subprocess.run([sys.executable, "-I", script, "pool", res, doms, out], check=True)
            with open(os.path.join(out, "pool", "example.com.txt")) as f:
                self.assertEqual(f.read().split(), ["a.example.com", "b.example.com", "dead.example.com"])
            write(os.path.join(out, "verified", "example.com.jsonl"),
                  '{"host":"a.example.com","a":["1.2.3.4"]}\n{"host":"b.example.com","cname":["x.net"]}\n')
            r = subprocess.run([sys.executable, "-I", script, "grade", out, doms], check=True, capture_output=True, text=True)
            self.assertIn("azhaq-subs", r.stdout)
            with open(os.path.join(out, "summary.json")) as f:
                s = json.load(f)
            sf, az = s["names"]["subfinder"], s["names"]["azhaq-subs"]
            self.assertEqual((sf["reported"], sf["confirmed"], sf["recall"], sf["precision"]), (2, 1, 0.5, 0.5))
            self.assertEqual((az["confirmed"], az["recall"], az["unique_confirmed"], az["failed_runs"]), (2, 1.0, 1, 1))
            self.assertEqual(s["urls"]["azhaq-urls"]["pool_share"], 1.0)
            self.assertEqual(s["urls"]["gau"]["unique"], 0)


if __name__ == "__main__":
    unittest.main()
