import os
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "publish.sh")
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]


def git(*args, cwd):
    return subprocess.run(GIT + list(args), cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


class PublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bare = os.path.join(self.tmp.name, "remote.git")
        git("init", "-q", "--bare", self.bare, cwd=self.tmp.name)
        self.url = "file://" + self.bare

    def init_branch(self):
        w = os.path.join(self.tmp.name, "init")
        git("init", "-q", w, cwd=self.tmp.name)
        git("checkout", "-q", "-b", "ci-results", cwd=w)
        with open(os.path.join(w, "README"), "w") as f:
            f.write("results\n")
        git("add", "-A", cwd=w)
        git("commit", "-qm", "init", cwd=w)
        git("push", "-q", self.url, "ci-results", cwd=w)

    def publish(self, n, dest=None, name="result.json"):
        src = os.path.join(self.tmp.name, f"src{n}")
        os.makedirs(src, exist_ok=True)
        path = os.path.join(src, name)
        with open(path, "w") as f:
            f.write(f'{{"n": {n}}}\n')
        env = dict(os.environ, PUBLISH_REPO=self.url)
        return subprocess.run(["bash", SCRIPT, dest or f"run/job{n}", path], env=env,
                              capture_output=True, text=True, timeout=300)

    def check_landed(self, count, extra):
        out = git("--git-dir", self.bare, "ls-tree", "-r", "--name-only",
                  "ci-results", cwd=self.tmp.name).split()
        for n in range(count):
            self.assertIn(f"run/job{n}/result.json", out)
        parents = git("--git-dir", self.bare, "log", "--format=%P",
                      "ci-results", cwd=self.tmp.name).splitlines()
        self.assertEqual(len(parents), count + extra)
        self.assertTrue(all(len(p.split()) <= 1 for p in parents), "merge commit")

    def run_all(self, count):
        with ThreadPoolExecutor(max_workers=count) as ex:
            res = list(ex.map(self.publish, range(count)))
        for r in res:
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("tries", r.stdout)
        return res

    def test_ten_at_once_on_existing_branch(self):
        self.init_branch()
        self.run_all(10)
        self.check_landed(10, 1)

    def test_ten_at_once_on_empty_repository(self):
        self.run_all(10)
        self.check_landed(10, 0)

    def test_republish_same_files_is_a_no_op(self):
        self.init_branch()
        self.assertEqual(self.publish(0).returncode, 0)
        r = self.publish(0)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.check_landed(1, 1)

    def test_shards_sharing_a_folder_keep_each_others_files(self):
        # The shards of one bench run publish into one folder, and a trial's
        # heartbeat into the folder of its results: nothing is removed.
        self.init_branch()
        with ThreadPoolExecutor(max_workers=6) as ex:
            res = list(ex.map(lambda n: self.publish(n, "bench/x", f"shard{n}.json"), range(6)))
        for r in res:
            self.assertEqual(r.returncode, 0, r.stderr)
        out = git("--git-dir", self.bare, "ls-tree", "-r", "--name-only",
                  "ci-results", cwd=self.tmp.name).split()
        for n in range(6):
            self.assertIn(f"bench/x/shard{n}.json", out)

    def test_a_dest_outside_the_branch_is_refused(self):
        self.init_branch()
        for dest in ("/abs", "a/../../b"):
            r = self.publish(0, dest)
            self.assertEqual(r.returncode, 2, dest)


if __name__ == "__main__":
    unittest.main()
