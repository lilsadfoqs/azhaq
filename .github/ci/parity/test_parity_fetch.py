"""parity/fetch.sh: the token goes to the API only, and a spent limit names itself and leaves no half-made folder.
    python3 -m unittest discover -s .github/ci/parity
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
import summary  # noqa: E402
from test_fetch import AGE, BEARER, CURL, TOKEN, limit_file  # noqa: E402
from test_parity import KEY, fx, write  # noqa: E402


class ParityFetch(unittest.TestCase):
    SAMPLES = ("s1", "s2", "s3")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.fx = os.path.join(t, "fx")
        for s in self.SAMPLES:
            d = os.path.join(self.fx, "repo", "parity", "demo", s)
            os.makedirs(d)
            sm = summary.sample(KEY, fx()["grade"], fx()["leads"], 1800)
            write(os.path.join(d, "summary.json.age"), json.dumps(sm))
            write(os.path.join(d, "key.json.age"), json.dumps(KEY))
            pack = os.path.join(t, "pack")
            os.makedirs(pack, exist_ok=True)
            write(os.path.join(pack, "replay.json"), "{}")
            subprocess.run(["tar", "-czf", os.path.join(d, "sample.tgz.age"), "-C", pack, "replay.json"], check=True)
        self.bin = os.path.join(t, "bin")
        os.makedirs(self.bin)
        for name, body in (("curl", CURL), ("age", AGE)):
            p = os.path.join(self.bin, name)
            write(p, body)
            os.chmod(p, 0o755)
        self.work = os.path.join(t, "work")
        os.makedirs(self.work)

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, dest, token=None):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FX=self.fx,
                   AZHAQ_AGE_KEY=os.path.join(self.tmp.name, "key"))
        for var in ("GH_TOKEN", "GITHUB_TOKEN"):
            env.pop(var, None)  # the shell's own tokens never reach a test
        env.update(token or {})
        return subprocess.run(["bash", os.path.join(HERE, "fetch.sh"), "demo", dest],
                              cwd=self.work, env=env, capture_output=True, text=True)

    def calls(self):
        with open(os.path.join(self.fx, "calls")) as f:
            return [line.split(" ", 1) for line in f.read().splitlines() if line.startswith("https://")]

    def spent(self, after):
        limit_file(self.fx, after, 403, "x-ratelimit-remaining: 0", "x-ratelimit-reset: %d" % (int(time.time()) + 600))

    def test_the_token_goes_to_every_listing_and_to_no_download(self):
        r = self.fetch(os.path.join(self.work, "d"), {"GH_TOKEN": TOKEN})
        self.assertEqual(r.returncode, 0, r.stderr)
        api = [rest for u, rest in self.calls() if u.startswith("https://api.github.com/")]
        raw = [rest for u, rest in self.calls() if u.startswith("https://raw.githubusercontent.com/")]
        self.assertEqual(len(api), 4)  # the run's listing and one for each sample
        for rest in api:
            self.assertTrue(rest.startswith("auth=" + BEARER + " "), rest)
        self.assertTrue(raw)
        for rest in raw:
            self.assertTrue(rest.startswith("auth=none "), rest)
        for text in (r.stdout, r.stderr, *(rest.split("args=", 1)[1] for _, rest in self.calls())):
            self.assertNotIn(TOKEN, text)

    def test_without_a_token_no_header_is_sent(self):
        r = self.fetch(os.path.join(self.work, "d"))
        self.assertEqual(r.returncode, 0, r.stderr)
        for _, rest in self.calls():
            self.assertTrue(rest.startswith("auth=none "), rest)

    def test_the_limit_on_the_first_listing_removes_the_folder_it_made(self):
        self.spent(0)
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the GitHub API limit is spent (HTTP 403", r.stderr)
        self.assertIn("(in 10 minutes)", r.stderr)
        self.assertIn("set GH_TOKEN", r.stderr)
        self.assertFalse(os.path.exists(dest))

    def test_the_limit_on_the_first_sample_removes_it_and_the_folder(self):
        self.spent(1)  # the run's listing is served, s1's is not
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("limit is spent", r.stderr)
        self.assertFalse(os.path.exists(dest))

    def test_the_limit_in_the_middle_keeps_whole_samples_marked_and_no_empty_one(self):
        self.spent(3)  # the run's, s1's and s2's listings are served; s3's is not
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("limit is spent", r.stderr)
        self.assertEqual(r.stdout, "")  # no table over part of the samples
        self.assertEqual(sorted(os.listdir(dest)), ["INCOMPLETE.txt", "s1", "s2"])
        for s in ("s1", "s2"):
            self.assertTrue(os.path.exists(os.path.join(dest, s, "summary.json")))
        with open(os.path.join(dest, "INCOMPLETE.txt")) as f:
            self.assertIn("missing: s3 and the samples after it", f.read())
        os.remove(os.path.join(self.fx, "limit"))  # a rerun after the reset completes and clears the mark
        r = self.fetch(dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(dest)), ["s1", "s2", "s3"])
        self.assertTrue(r.stdout.startswith("3 samples"), r.stdout)

    def test_a_folder_that_was_there_stays_on_the_limit(self):
        self.spent(0)
        dest = os.path.join(self.work, "d")
        os.makedirs(os.path.join(dest, "old"))
        write(os.path.join(dest, "old", "keep.txt"), "mine")
        self.assertNotEqual(self.fetch(dest).returncode, 0)
        self.assertTrue(os.path.exists(os.path.join(dest, "old", "keep.txt")))

    def test_a_403_that_is_not_the_limit_is_a_plain_error(self):
        limit_file(self.fx, 0, 403, "x-ratelimit-remaining: 4999")
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("HTTP 403", r.stderr)
        self.assertNotIn("limit is spent", r.stderr)


if __name__ == "__main__":
    unittest.main()
