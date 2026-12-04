import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "install-first-map.sh")

# A stand-in for azhaq: prints the rows and summary a mode asks for, and keeps
# its run folder in ./.azhaq like the real one.
FAKE = r"""#!/bin/bash
mode=$(cat "$(dirname "$0")/mode")
url=$1
db=$PWD/.azhaq/runs/r1/workspace.db
[ "$mode" = outside ] && db=/elsewhere/workspace.db
mkdir -p "$PWD/.azhaq/runs/r1"
[ "$mode" = stray ] && mkdir -p "$HOME/.config" && : > "$HOME/.config/azhaq.json"
[ "$mode" = tmpfile ] && : > "$TMPDIR/left"
[ "$mode" = slow ] && sleep 2
echo "{\"type\":\"URL\",\"key\":\"$url\",\"status\":200}"
[ "$mode" = nolink ] || echo "{\"type\":\"URL\",\"key\":\"${url}two.html\",\"status\":200}"
req=3; pages=2
[ "$mode" = norequests ] && req=0
[ "$mode" = nopages ] && pages=0
echo "{\"type\":\"summary\",\"exit\":0,\"requests\":$req,\"counts\":{\"pages\":$pages},\"db\":\"$db\"}" >&2
[ "$mode" = fail ] && exit 3
exit 0
"""


class InstallFirstMap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bin = os.path.join(self.tmp.name, "azhaq")
        with open(self.bin, "w") as f:
            f.write(FAKE)
        os.chmod(self.bin, 0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, mode, *extra):
        # The script runs azhaq with a clean environment, so the mode is a file.
        with open(os.path.join(self.tmp.name, "mode"), "w") as f:
            f.write(mode)
        return subprocess.run(["bash", SCRIPT, "-b", self.bin, *extra],
                              capture_output=True, text=True, timeout=60)

    def test_clean_map_passes(self):
        r = self.run_script("ok")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("from install start to first result", r.stdout)

    def test_each_failure_is_named(self):
        cases = {
            "fail": "exit 3",
            "norequests": "no requests sent",
            "nopages": "no page row",
            "nolink": "page the fixture links to",
            "outside": "not under the temporary home",
            "stray": "written outside the run home: /.config",
            "tmpfile": "left in the temp directory",
        }
        for mode, want in cases.items():
            with self.subTest(mode=mode):
                r = self.run_script(mode)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(want, r.stdout)

    def test_slow_run_fails(self):
        r = self.run_script("slow", "-m", "1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("over 1s", r.stdout)

    def test_needs_a_version_or_binary(self):
        r = subprocess.run(["bash", SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
