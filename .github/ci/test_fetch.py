import json
import os
import signal
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# $FX/calls logs each call: its URL, the Authorization header it carried (from -H or a -K config
# on stdin) and its argv. A file $FX/limit makes the API answer like a spent limit once the
# number of calls on its first line has been served: line 2 is the status, the rest are headers.
CURL = r"""#!/bin/bash
# A stand-in for curl: the GitHub contents API and raw files, served from $FX/repo.
out=""; url=""; hdr=""; cfg=""; auth=none; args="$*"
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2;; -D) hdr=$2; shift 2;; -K) cfg=$2; shift 2;;
  -H) case $2 in [Aa]uthorization:*) auth=$2;; esac; shift 2;; -*) shift;; *) url=$1; shift;; esac; done
if [ "$cfg" = - ]; then auth=$(sed -n 's/^header = "\(.*\)"$/\1/p'); [ -n "$auth" ] || auth=none; fi
mkdir -p "$FX"
echo "$url auth=$auth args=$args" >>"$FX/calls"
# A file $FX/hold makes an API call wait that many seconds first, after it touches $FX/holding.
if [[ $url == https://api.github.com/* ]] && [ -f "$FX/hold" ]; then
  : >"$FX/holding"; trap 'kill $nap 2>/dev/null; exit 143' TERM
  sleep "$(cat "$FX/hold")" & nap=$!; wait $nap
fi
if [[ $url == https://api.github.com/repos/*/contents/* ]]; then
  if [ -f "$FX/limit" ] && [ "$(grep -c '^https://api' "$FX/calls")" -gt "$(sed -n 1p "$FX/limit")" ]; then
    code=$(sed -n 2p "$FX/limit")
    [ -z "$hdr" ] || { echo "HTTP/2 $code"; sed -n '3,$p' "$FX/limit"; echo; } >"$hdr"
    echo "curl: (22) The requested URL returned error: $code" >&2; exit 22
  fi
  [ -z "$hdr" ] || printf 'HTTP/2 200\r\nx-ratelimit-remaining: 59\r\n\r\n' >"$hdr"
  p=${url#*/contents/}; p=${p%%\?*}
  [ -d "$FX/repo/$p" ] || { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
  python3 -I - "$FX/repo/$p" <<'PY'
import sys, os, json
d = sys.argv[1]
print(json.dumps([{"name": n, "type": "dir" if os.path.isdir(os.path.join(d, n)) else "file"} for n in sorted(os.listdir(d))]))
PY
elif [[ $url == https://raw.githubusercontent.com/*/ci-results/* ]]; then
  p=${url#*/ci-results/}; [ -f "$FX/repo/$p" ] || exit 22; cp "$FX/repo/$p" "$out"
else exit 6; fi
"""

# A stand-in for age: -d -i KEY -o OUT IN copies IN to OUT.
AGE = """#!/bin/bash
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2;; -i) shift 2;; -d) shift;; *) in=$1; shift;; esac; done
cp "$in" "$out"
"""


class FetchBase(unittest.TestCase):
    PARTS = ("a1", "a2", "a3", "a4", "b1", "b2", "b3", "b4")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.fx = os.path.join(t, "fx")
        self.publish(self.PARTS)
        self.bin = os.path.join(t, "bin")
        os.makedirs(self.bin)
        for name, body in (("curl", CURL), ("age", AGE)):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)
        self.work = os.path.join(t, "work")
        os.makedirs(self.work)
        os.makedirs(os.path.join(t, "home"))
        open(os.path.join(t, "key"), "w").close()

    def publish(self, parts, name="trial-20"):
        t = self.tmp.name
        for part in parts:
            d = os.path.join(self.fx, "repo", "trial", name, part)
            os.makedirs(d)
            with open(os.path.join(d, "scores.json.age"), "w") as f:
                json.dump({"part": part}, f)
            with open(os.path.join(d, "key.json.age"), "w") as f:
                f.write("{}")
            pack = os.path.join(t, "pack")
            os.makedirs(pack, exist_ok=True)
            with open(os.path.join(pack, "REPORT.md"), "w") as f:
                f.write("report " + part)
            subprocess.run(["tar", "-czf", os.path.join(d, "trial.tgz.age"), "-C", pack, "REPORT.md"], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def env(self, token=None, tag=None, extra=None):
        env = dict(os.environ, FX=self.fx, HOME=os.path.join(self.tmp.name, "home"),
                   AZHAQ_AGE_KEY=os.path.join(self.tmp.name, "key"),
                   PATH=self.bin + os.pathsep + os.environ["PATH"])
        for var in ("FETCH_TAG", "GH_TOKEN", "GITHUB_TOKEN"):
            env.pop(var, None)  # the shell's own tokens never reach a test
        env.update(token or {})
        env.update(extra or {})
        if tag:
            env["FETCH_TAG"] = tag
        return env

    def fetch(self, dest, *, tag=None, name="20", token=None, extra=None, shell=("bash",)):
        return subprocess.run([*shell, os.path.join(HERE, "fetch.sh"), "trial", name, dest],
                              cwd=self.work, env=self.env(token, tag, extra), capture_output=True, text=True)

    def check_parts(self, root, parts=PARTS):
        self.assertEqual(sorted(p for p in os.listdir(root) if os.path.isdir(os.path.join(root, p))), sorted(parts))
        for part in parts:
            d = os.path.join(root, part)
            with open(os.path.join(d, "scores.json")) as f:
                self.assertEqual(json.load(f), {"part": part})  # decrypted as JSON, not unpacked
            with open(os.path.join(d, "REPORT.md")) as f:
                self.assertEqual(f.read(), "report " + part)  # the archive after it is unpacked
            self.assertTrue(os.path.exists(os.path.join(d, "key.json")))


class FetchGate(FetchBase):
    def test_every_part_into_dir_part(self):
        dest = os.path.join(self.work, "abs")
        r = self.fetch(dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.check_parts(dest)

    def test_one_and_two_samples_bring_back_their_parts_only(self):
        self.publish(("a", "b"), "trial-21")
        self.publish(("a1", "a2", "b1", "b2"), "trial-22")
        for name, parts in (("21", ("a", "b")), ("22", ("a1", "a2", "b1", "b2"))):
            dest = os.path.join(self.work, "t" + name)
            r = self.fetch(dest, name=name)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.check_parts(dest, parts)

    def test_relative_dir_is_not_nested(self):
        r = self.fetch("out")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.check_parts(os.path.join(self.work, "out"))
        self.assertFalse(os.path.exists(os.path.join(self.work, "out", "out")))

    def test_one_part_by_tag(self):
        r = self.fetch("one", tag="trial-20/a4")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.work, "one", "REPORT.md")))


TOKEN = "test-token-value"
BEARER = "Authorization: Bearer " + TOKEN


def limit_file(fx, after, status, *headers):
    os.makedirs(fx, exist_ok=True)
    with open(os.path.join(fx, "limit"), "w") as f:
        f.write("\n".join([str(after), str(status), *headers]) + "\n")


class FetchToken(FetchBase):
    """The listing carries GH_TOKEN (else GITHUB_TOKEN) to api.github.com and nothing else does."""

    def calls(self):
        with open(os.path.join(self.fx, "calls")) as f:
            rows = [line.split(" ", 1) for line in f.read().splitlines()]
        return [(u, rest) for u, rest in rows if u.startswith("https://")]

    def check_auth(self, dest, want):
        r = self.fetch(dest, token=self.token)
        self.assertEqual(r.returncode, 0, r.stderr)
        api = [rest for u, rest in self.calls() if u.startswith("https://api.github.com/")]
        raw = [rest for u, rest in self.calls() if u.startswith("https://raw.githubusercontent.com/")]
        self.assertTrue(api and raw)
        for rest in api:
            self.assertTrue(rest.startswith("auth=" + want + " "), rest)
        for rest in raw:
            self.assertTrue(rest.startswith("auth=none "), rest)  # never to another host
        for text in (r.stdout, r.stderr, *(rest.split("args=", 1)[1] for _, rest in self.calls())):
            self.assertNotIn(TOKEN, text)  # not printed, not in the process list
        return r

    def test_gh_token_is_sent_to_the_api_only(self):
        self.token = {"GH_TOKEN": TOKEN}
        self.check_auth(os.path.join(self.work, "d"), BEARER)

    def test_github_token_alone_is_sent_too(self):
        self.token = {"GITHUB_TOKEN": TOKEN}
        self.check_auth(os.path.join(self.work, "d"), BEARER)

    def test_gh_token_comes_first(self):
        self.token = {"GH_TOKEN": TOKEN, "GITHUB_TOKEN": "other-token-value"}
        self.check_auth(os.path.join(self.work, "d"), BEARER)

    def test_without_a_token_no_header_is_sent(self):
        self.token = None
        self.check_auth(os.path.join(self.work, "d"), "none")

    def test_an_empty_gh_token_falls_back_to_github_token(self):
        self.token = {"GH_TOKEN": "", "GITHUB_TOKEN": TOKEN}
        self.check_auth(os.path.join(self.work, "d"), BEARER)


class FetchHygiene(FetchBase):
    """gh_api leaves no temporary file on an interrupt, keeps the token out of a trace and refuses a token
    a header cannot carry."""

    API = "https://api.github.com/repos/x/contents/y"

    def setUp(self):
        super().setUp()
        self.scratch = os.path.join(self.tmp.name, "scratch")
        os.makedirs(self.scratch)

    def calls_file(self):
        return os.path.join(self.fx, "calls")

    def run_in_shell(self, script, token=None):
        """Runs `script` in a bash that has sourced gh_api.sh; $2 is the API URL."""
        p = subprocess.Popen(["bash", "-c", '. "$1"; ' + script, "sh", os.path.join(HERE, "gh_api.sh"), self.API],
                             cwd=self.work, env=self.env(token=token, extra={"TMPDIR": self.scratch}),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return p

    def forget(self, name):
        if os.path.exists(os.path.join(self.fx, name)):
            os.remove(os.path.join(self.fx, name))

    def hold(self, seconds):
        os.makedirs(self.fx, exist_ok=True)
        with open(os.path.join(self.fx, "hold"), "w") as f:
            f.write(str(seconds))

    def wait_holding(self, p):
        marker = os.path.join(self.fx, "holding")
        for _ in range(200):
            if os.path.exists(marker):
                return
            self.assertIsNone(p.poll(), "the script ended before it reached the API call")
            time.sleep(0.05)
        self.fail("the API call never started")

    def test_an_interrupt_of_the_whole_fetch_leaves_no_temporary_file(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(sig=sig.name):
                self.forget("holding")
                self.hold(30)
                dest = os.path.join(self.work, "d" + sig.name)
                p = subprocess.Popen(["bash", os.path.join(HERE, "fetch.sh"), "trial", "20", dest], cwd=self.work,
                                     env=self.env(token={"GH_TOKEN": TOKEN}, extra={"TMPDIR": self.scratch}),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
                self.wait_holding(p)
                self.assertTrue(os.listdir(self.scratch), "the call holds its files while it waits")
                os.killpg(p.pid, sig)  # what ^C or a cancelled job sends: the whole group
                out, err = p.communicate(timeout=15)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(os.listdir(self.scratch), [])
                self.assertNotIn(TOKEN, out + err)

    def test_a_signal_to_the_shell_alone_stops_the_call_and_leaves_no_file(self):
        self.hold(3)
        p = self.run_in_shell('gh_api "$2"; echo after', token={"GH_TOKEN": TOKEN})
        self.wait_holding(p)
        self.assertTrue(os.listdir(self.scratch))
        p.terminate()  # only the shell, not its group
        out, err = p.communicate(timeout=15)
        self.assertEqual(p.returncode, 143)
        self.assertNotIn("after", out)
        self.assertEqual(os.listdir(self.scratch), [])

    def test_the_callers_own_traps_are_back_after_the_call(self):
        script = ("trap 'echo mine' TERM; before=$(trap -p INT TERM); gh_api \"$2\" >/dev/null; "
                  "[ \"$before\" = \"$(trap -p INT TERM)\" ] && echo same; trap - TERM; gh_api \"$2\" >/dev/null; "
                  "[ -z \"$(trap -p INT TERM)\" ] && echo none")
        p = self.run_in_shell(script)
        out, err = p.communicate(timeout=15)
        self.assertEqual(out.split(), ["same", "none"], err)
        self.assertEqual(os.listdir(self.scratch), [])

    def test_a_failed_mktemp_is_an_error_that_sends_nothing(self):
        r = self.fetch(os.path.join(self.work, "d"), token={"GH_TOKEN": TOKEN},
                       extra={"TMPDIR": os.path.join(self.tmp.name, "no", "such", "dir")})
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.calls_file()))
        self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def test_a_trace_never_shows_the_token(self):
        made_up = "trace-token-9f3a"
        r = self.fetch(os.path.join(self.work, "d"), token={"GH_TOKEN": made_up}, shell=("bash", "-x"))
        self.assertEqual(r.returncode, 0, r.stderr.replace(made_up, "***"))
        self.assertNotIn(made_up, r.stdout + r.stderr)
        self.assertIn("+ parts=", r.stderr)  # the trace is on again after the call

    def test_a_trace_is_back_as_the_caller_had_it(self):
        made_up = "trace-token-9f3a"
        for before, want in (("set -x", "ON"), (":", "OFF")):
            with self.subTest(before=before):
                script = before + '; gh_api "$2" >/dev/null; case $- in *x*) echo ON;; *) echo OFF;; esac'
                p = self.run_in_shell(script, token={"GH_TOKEN": made_up})
                out, err = p.communicate(timeout=15)
                self.assertEqual(out.split()[-1], want, err.replace(made_up, "***"))
                self.assertNotIn(made_up, out + err)

    def test_a_token_a_header_cannot_carry_is_refused_before_any_request(self):
        for bad in ('sec"ret-9f3a', "sec\\ret-9f3a", "sec\nret-9f3a", "sec\rret-9f3a"):
            with self.subTest(token=repr(bad).replace("sec", "x")[:6]):
                self.forget("calls")
                r = self.fetch(os.path.join(self.work, "d"), token={"GH_TOKEN": bad}, extra={"TMPDIR": self.scratch})
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(os.path.exists(self.calls_file()))
                self.assertEqual(r.stderr.count("has a character a header cannot carry"), 1, r.stderr)
                self.assertNotIn("sec", r.stdout + r.stderr)
                self.assertNotIn("9f3a", r.stdout + r.stderr)
                self.assertEqual(os.listdir(self.scratch), [])

    def test_a_token_from_github_token_is_checked_too(self):
        r = self.fetch(os.path.join(self.work, "d"), token={"GITHUB_TOKEN": 'sec"ret'})
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.calls_file()))


class FetchLimit(FetchBase):
    """A spent limit is named, with its reset, and leaves no empty folder behind."""

    def spent(self, after=0, status=403, **kw):
        reset = int(time.time()) + 1800
        limit_file(self.fx, after, status, "x-ratelimit-remaining: 0", "x-ratelimit-reset: %d" % reset)

    def test_a_spent_limit_is_named_and_removes_the_folder_it_made(self):
        self.spent()
        dest = os.path.join(self.work, "new", "deeper")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the GitHub API limit is spent (HTTP 403", r.stderr)
        self.assertRegex(r.stderr, r"it resets at \d{4}-\d\d-\d\d \d\d:\d\d \(in 30 minutes\)")
        self.assertIn("set GH_TOKEN", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.work, "new")))  # the folder and the parent it made

    def test_with_a_token_the_hint_to_set_one_is_not_given(self):
        self.spent()
        r = self.fetch(os.path.join(self.work, "d"), token={"GH_TOKEN": TOKEN})
        self.assertIn("the GitHub API limit is spent", r.stderr)
        self.assertNotIn("set GH_TOKEN", r.stderr)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def test_retry_after_gives_the_wait(self):
        limit_file(self.fx, 0, 429, "retry-after: 120")
        r = self.fetch(os.path.join(self.work, "d"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("(HTTP 429", r.stderr)
        self.assertIn("in 2 minutes)", r.stderr)

    def test_a_folder_that_was_there_stays(self):
        self.spent()
        dest = os.path.join(self.work, "old")
        os.makedirs(dest)
        with open(os.path.join(dest, "keep.txt"), "w") as f:
            f.write("mine")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("limit is spent", r.stderr)
        with open(os.path.join(dest, "keep.txt")) as f:
            self.assertEqual(f.read(), "mine")

    def test_an_empty_folder_that_was_there_stays(self):
        self.spent()
        dest = os.path.join(self.work, "old")
        os.makedirs(dest)
        self.assertNotEqual(self.fetch(dest).returncode, 0)
        self.assertTrue(os.path.isdir(dest))

    def test_a_403_that_is_not_the_limit_is_a_plain_error(self):
        limit_file(self.fx, 0, 403, "x-ratelimit-remaining: 4999", "x-ratelimit-reset: 1")
        r = self.fetch(os.path.join(self.work, "d"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("HTTP 403", r.stderr)
        self.assertNotIn("limit is spent", r.stderr)
        self.assertNotIn("resets at", r.stderr)

    def test_another_failure_is_as_before(self):
        r = self.fetch(os.path.join(self.work, "d"), name="99")  # no such run: the listing is a 404
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("returned error: 404", r.stderr)  # curl's own message
        self.assertNotIn("limit is spent", r.stderr)

    def test_the_limit_in_the_first_part_leaves_nothing(self):
        self.spent(after=1)  # the trial's own listing is served, a part's is not
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("limit is spent", r.stderr)
        self.assertFalse(os.path.exists(dest))

    def test_the_limit_after_some_parts_keeps_them_marked_and_a_rerun_clears_the_mark(self):
        self.spent(after=3)  # the trial's listing, a1's and a2's are served; a3's is not
        dest = os.path.join(self.work, "d")
        r = self.fetch(dest)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("limit is spent", r.stderr)
        self.assertEqual(sorted(os.listdir(dest)), ["INCOMPLETE.txt", "a1", "a2"])
        self.assertTrue(os.path.exists(os.path.join(dest, "a2", "REPORT.md")))  # what is there is whole
        with open(os.path.join(dest, "INCOMPLETE.txt")) as f:
            self.assertIn("missing: a3 and the parts after it", f.read())
        os.remove(os.path.join(self.fx, "limit"))
        r = self.fetch(dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(dest, "INCOMPLETE.txt")))
        self.check_parts(dest)

    def test_a_gate_stops_at_the_limit_and_leaves_no_folder(self):
        self.spent()
        dest = os.path.join(self.work, "g")
        env = dict(os.environ, FX=self.fx, HOME=os.path.join(self.tmp.name, "home"),
                   AZHAQ_AGE_KEY=os.path.join(self.tmp.name, "key"), PATH=self.bin + os.pathsep + os.environ["PATH"])
        for var in ("FETCH_TAG", "GH_TOKEN", "GITHUB_TOKEN"):
            env.pop(var, None)
        r = subprocess.run(["bash", os.path.join(HERE, "fetch.sh"), "gate", "20", dest],
                           cwd=self.work, env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stderr.count("limit is spent"), 1)  # the hunt half is not tried
        self.assertFalse(os.path.exists(dest))


class Watch(unittest.TestCase):
    """watch.sh against a stand-in for ci-results: queued samples must hold a run back from "done"."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.fx = os.path.join(t, "fx")
        os.makedirs(os.path.join(t, "bin"))
        with open(os.path.join(t, "bin", "curl"), "w") as f:
            f.write(CURL)
        os.chmod(os.path.join(t, "bin", "curl"), 0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def done(self, *parts):
        for part in parts:
            d = os.path.join(self.fx, "repo", "trial", "trial-30", part)
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, "trial.tgz.age"), "w").close()

    def watch(self, expect=""):
        env = dict(os.environ, FX=self.fx, POLL="1", DEADLINE="1", WATCH_EXPECT=expect,
                   PATH=os.path.join(self.tmp.name, "bin") + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", os.path.join(HERE, "watch.sh"), "trial-30"], env=env, capture_output=True, text=True)

    def test_every_part_of_four_samples_is_seen(self):
        self.done("a1", "a2", "a3", "a4", "b1", "b2", "b3", "b4")
        r = self.watch("a1 a2 a3 a4 b1 b2 b3 b4")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "trial-30: done"))

    def test_a_queued_sample_keeps_the_run_going(self):
        self.done("a1", "a2", "b1", "b2")  # a3, a4, b3, b4 wait for a free slot
        r = self.watch("a1 a2 a3 a4 b1 b2 b3 b4")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not started yet: a3 a4 b3 b4", r.stdout)

    def test_without_an_expectation_the_parts_seen_decide(self):
        self.done("a", "b")
        r = self.watch()
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "trial-30: done"))


if __name__ == "__main__":
    unittest.main()
