"""Tests for the control kind's candidate (control/orvel, install-stack.sh, README.md),
its place in trial.yml and run.sh:
    python3 -m unittest discover -s .github/ci -p "test_*.py"
No real tool is installed or run: stubs stand in for the stack.
"""
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
CONTROL = os.path.join(HERE, "control")
ROOT = os.path.join(HERE, "..", "..")
SUBS = {"subs": "subfinder", "resolve": "dnsx", "perms": "alterx", "probe": "httpx", "crawl": "katana", "fuzz": "ffuf", "params": "arjun",
        "urls": "gau", "ports": "naabu", "scan": "nmap", "vulns": "nuclei", "shots": "gowitness"}


def table(path=os.path.join(CONTROL, "stack.tsv")):
    rows = []
    with open(path) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                rows.append(line.rstrip("\n").split("\t"))
    return rows


# A stand-in for every tool: logs its name and arguments, writes $CANNED/NAME to the file after -o (-oX for
# nmap), exits with $RC_NAME.
FAKE = """#!/bin/sh
n=$(basename "$0")
echo "$n $*" >> "$LOG"
out=""
while [ $# -gt 0 ]; do { [ "$1" = -o ] || [ "$1" = -oX ]; } && out=$2; shift; done
[ -n "$out" ] && [ -f "$CANNED/$n" ] && cat "$CANNED/$n" > "$out"
eval "exit \\${RC_$n:-0}"
"""

CANNED = {
    "subfinder": '{"host":"www.example.test","input":"example.test","source":["x"]}\n{"host":"api.example.test","input":"example.test"}\n',
    "dnsx": '{"host":"www.example.test","a":["10.0.0.1"]}\n{"host":"example.test","a":["10.0.0.2"]}\n',
    "alterx": "dev-www.example.test\ndev-api.example.test\n",
    "naabu": '{"ip":"10.0.0.1","port":80}\n{"host":"example.test","ip":"10.0.0.2","port":8080}\n',
    "httpx": '{"url":"http://10.0.0.1:80","status_code":200}\n{"url":"http://example.test:8080","status_code":404}\n',
    "katana": '{"request":{"endpoint":"http://10.0.0.1:80/a"}}\n',
    "nmap": "<nmaprun/>\n",
}


class Orvel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        shutil.copy(os.path.join(CONTROL, "orvel"), self.bin)
        shutil.copy(os.path.join(CONTROL, "stack.tsv"), os.path.join(self.bin, "orvel-stack.tsv"))
        self.canned = os.path.join(self.tmp, "canned")
        os.makedirs(self.canned)
        for name, text in CANNED.items():
            with open(os.path.join(self.canned, name), "w") as f:
                f.write(text)
        self.log = os.path.join(self.tmp, "log")
        for tool in SUBS.values():
            p = os.path.join(self.bin, tool)
            with open(p, "w") as f:
                f.write(FAKE)
            os.chmod(p, 0o755)

    def orvel(self, *args, env=None, cwd=None):
        e = dict(os.environ, LOG=self.log, CANNED=self.canned, PATH="/usr/bin:/bin")
        e.update(env or {})
        return subprocess.run([os.path.join(self.bin, "orvel"), *args], capture_output=True, text=True, env=e, cwd=cwd or self.tmp)

    def calls(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def test_each_subcommand_runs_its_tool_with_the_arguments_unchanged(self):
        for sub, tool in SUBS.items():
            r = self.orvel(sub, "-d", "a b", "--flag=1", "x*")
            self.assertEqual(r.returncode, 0, (sub, r.stderr))
            self.assertEqual(self.calls()[-1], "%s -d a b --flag=1 x*" % tool, sub)

    def test_the_exit_code_is_the_tools(self):
        for rc in (0, 1, 3, 7, 130):
            r = self.orvel("scan", "-sV", env={"RC_nmap": str(rc)})
            self.assertEqual(r.returncode, rc)

    def test_the_tools_beside_it_win_over_the_path(self):
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        with open(os.path.join(other, "dnsx"), "w") as f:
            f.write("#!/bin/sh\necho from-path\n")
        os.chmod(os.path.join(other, "dnsx"), 0o755)
        r = self.orvel("resolve", env={"PATH": other + ":/usr/bin:/bin"})
        self.assertEqual(r.stdout, "")
        self.assertEqual(self.calls(), ["dnsx "])

    def test_a_missing_tool_and_an_unknown_subcommand(self):
        os.remove(os.path.join(self.bin, "ffuf"))
        r = self.orvel("fuzz", "-u", "x")
        self.assertEqual(r.returncode, 127)
        self.assertIn("ffuf is not installed", r.stderr)
        r = self.orvel("nonsense")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown subcommand", r.stderr)

    def test_help_and_version_say_what_it_is_and_list_every_tool(self):
        for args in (("help",), ("-h",), ()):
            r = self.orvel(*args)
            self.assertEqual(r.returncode, 0)
            self.assertIn("a front end over the usual recon tools", r.stdout)
            self.assertIn("tools' own documentation applies", r.stdout)
            self.assertIn("no scope enforcement, no request ledger, no\nsafety features", r.stdout)
            for sub, tool in SUBS.items():
                self.assertRegex(r.stdout, r"\n  %s +%s " % (sub, tool))
            self.assertIn("run [-r RESOLVERS] TARGET...", r.stdout)
        r = self.orvel("version")
        self.assertTrue(r.stdout.startswith("orvel 0.1.0 "), r.stdout)
        for sub, tool, version, *_ in table():
            self.assertRegex(r.stdout, r"\n  %s +%s +%s" % (sub, tool, "" if version == "apt" else re.escape(version)))

    def words(self):
        p = os.path.join(self.tmp, "words.txt")
        with open(p, "w") as f:
            f.write("www\napi\n")
        return p

    def names(self, calls=None):
        return [c.split()[0] for c in (self.calls() if calls is None else calls)]

    def test_run_chains_the_expert_commands_and_writes_each_output(self):
        words = self.words()
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out", "ORVEL_WORDS": words})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), [
            "subfinder -dL out/domains.txt -all -duc -silent -oJ -o out/subfinder.jsonl",
            "dnsx -d out/domains.txt -w %s -auto-wildcard -a -resp -duc -silent -json -o out/brute.jsonl" % words,
            "alterx -l out/hosts.txt -enrich -silent -o out/alterx.txt",
            "dnsx -l out/alterx.txt -auto-wildcard -a -resp -duc -silent -json -o out/permutations.jsonl",
            "dnsx -l out/hosts.txt -a -cname -resp -duc -silent -json -o out/dnsx.jsonl",
            "nuclei -l out/names.txt -tags takeover -ni -duc -silent -jsonl -o out/nuclei-takeover.jsonl",
            "naabu -list out/resolved.txt -top-ports 1000 -duc -silent -json -o out/naabu.jsonl",
            "httpx -l out/hostports.txt -title -tech-detect -status-code -web-server -follow-host-redirects -duc -silent -json -o out/httpx.jsonl",
            "nmap -sV -Pn -n --open -p 80 -oX out/nmap/nmap-10.0.0.1.xml 10.0.0.1",
            "nmap -sV -Pn -n --open -p 8080 -oX out/nmap/nmap-10.0.0.2.xml 10.0.0.2",
            "katana -list out/urls.txt -d 3 -jc -kf all -fs rdn -duc -silent -jsonl -o out/katana.jsonl",
        ])
        out = os.path.join(self.tmp, "out")
        for f in ("subfinder.jsonl", "brute.jsonl", "alterx.txt", "permutations.jsonl", "dnsx.jsonl", "naabu.jsonl", "httpx.jsonl",
                  "katana.jsonl", "nmap/nmap-10.0.0.1.xml", "nmap/nmap-10.0.0.2.xml"):
            self.assertGreater(os.path.getsize(os.path.join(out, f)), 0, f)
        with open(os.path.join(out, "hostports.txt")) as f:
            self.assertEqual(f.read().split(), ["10.0.0.1:80", "example.test:8080"])
        with open(os.path.join(out, "hosts.txt")) as f:
            self.assertEqual(f.read().split(), ["api.example.test", "example.test", "www.example.test"])
        with open(os.path.join(out, "urls.txt")) as f:
            self.assertEqual(f.read().split(), ["http://10.0.0.1:80", "http://example.test:8080"])
        self.assertIn("results in out", r.stderr)
        self.assertIn("naabu.jsonl", r.stdout)
        self.assertIn("nmap-10.0.0.1.xml", r.stdout)

    def test_the_brute_force_and_permutations_need_a_wordlist_and_say_so(self):
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.names(), ["subfinder", "dnsx", "nuclei", "naabu", "httpx", "nmap", "nmap", "katana"])
        self.assertIn("no wordlist (set ORVEL_WORDS); skipping the DNS brute force and permutations", r.stderr)
        self.assertNotIn("-w ", " ".join(self.calls()))

    def test_the_wordlist_beside_orvel_is_used_and_orvel_words_wins(self):
        beside = os.path.join(self.bin, "orvel-words.txt")
        with open(beside, "w") as f:
            f.write("www\n")
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dnsx -d out/domains.txt -w %s " % beside, self.calls()[1])
        self.assertNotIn("skipping", r.stderr)
        mine = self.words()
        self.orvel("run", "example.test", env={"ORVEL_OUT": "out2", "ORVEL_WORDS": mine})
        brute = [c for c in self.calls() if c.startswith("dnsx -d out2/")]
        self.assertEqual(len(brute), 1)
        self.assertIn("-w %s " % mine, brute[0])

    def test_a_wordlist_that_is_not_a_file_is_a_usage_error(self):
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out", "ORVEL_WORDS": os.path.join(self.tmp, "nope.txt")})
        self.assertEqual(r.returncode, 2)
        self.assertIn("is not a file", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_run_passes_resolvers_to_the_tools_that_resolve(self):
        r = self.orvel("run", "-r", "10.9.9.9", "example.test", env={"ORVEL_OUT": "out", "ORVEL_WORDS": self.words()})
        self.assertEqual(r.returncode, 0, r.stderr)
        for c in self.calls():
            tool = c.split()[0]
            if tool == "nuclei":
                # nuclei's -r takes a file only: orvel writes the address to one.
                self.assertIn("-r out/resolvers.txt ", c)
            elif tool in ("alterx", "nmap"):
                self.assertNotIn(" -r ", c)
            else:
                self.assertIn("-r 10.9.9.9 ", c, c)
        with open(os.path.join(self.tmp, "out", "resolvers.txt")) as f:
            self.assertEqual(f.read(), "10.9.9.9\n")
        # A file of resolvers goes through unchanged, nuclei's included.
        rf = os.path.join(self.tmp, "r.txt")
        with open(rf, "w") as f:
            f.write("10.1.1.1\n10.2.2.2\n")
        self.orvel("run", "-r", rf, "example.test", env={"ORVEL_OUT": "out2"})
        self.assertIn("nuclei -l out2/names.txt -r %s -tags takeover" % rf, "\n".join(self.calls()))
        r = self.orvel("run", "-r")
        self.assertEqual(r.returncode, 2)

    def test_run_names_a_folder_by_the_date_when_none_is_given(self):
        r = self.orvel("run", "example.test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue([d for d in os.listdir(self.tmp) if d.startswith("orvel-run-")])

    def test_an_address_skips_subfinder_the_brute_force_and_takeovers(self):
        r = self.orvel("run", "10.0.0.0/30", env={"ORVEL_OUT": "out", "ORVEL_WORDS": self.words()})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.names(), ["naabu", "httpx", "nmap", "nmap", "katana"])
        self.assertIn("no domain in the targets; skipping the DNS brute force and permutations", r.stderr)
        with open(os.path.join(self.tmp, "out", "resolved.txt")) as f:
            self.assertEqual(f.read().split(), ["10.0.0.0/30"])

    def test_nmap_gets_the_open_ports_of_each_address_in_one_run(self):
        with open(os.path.join(self.canned, "naabu"), "w") as f:
            f.write('{"host":"a.example.test","ip":"10.0.0.1","port":443}\n{"host":"b.example.test","ip":"10.0.0.1","port":80}\n'
                    '{"ip":"10.0.0.1","port":8080}\n{"host":"c.example.test","ip":"10.0.0.3","port":22}\n')
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 0, r.stderr)
        nmaps = [c for c in self.calls() if c.startswith("nmap")]
        self.assertEqual(nmaps, ["nmap -sV -Pn -n --open -p 443,80,8080 -oX out/nmap/nmap-10.0.0.1.xml 10.0.0.1",
                                 "nmap -sV -Pn -n --open -p 22 -oX out/nmap/nmap-10.0.0.3.xml 10.0.0.3"])

    def test_a_failing_stage_stops_the_run_with_its_exit_code(self):
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out", "RC_dnsx": "3"})
        self.assertEqual(r.returncode, 3)
        self.assertEqual(self.names(), ["subfinder", "dnsx"])
        self.assertIn("dnsx exited 3; stopping", r.stderr)
        # Any stage of the chain, the later ones included (without a wordlist: dnsx, nuclei, naabu, httpx, nmap, nmap, katana).
        for tool, before in (("nuclei", 2), ("naabu", 3), ("nmap", 5), ("katana", 7)):
            os.remove(self.log)
            r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out", "RC_" + tool: "4"})
            self.assertEqual(r.returncode, 4, tool)
            self.assertEqual(self.names()[-1], tool)
            self.assertIn("%s exited 4; stopping" % tool, r.stderr)
            self.assertEqual(len(self.calls()), before + 1, tool)

    def test_a_stage_that_finds_nothing_stops_the_run_and_says_so(self):
        os.remove(os.path.join(self.canned, "dnsx"))
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.names(), ["subfinder", "dnsx"])
        self.assertIn("resolve found nothing; stopping", r.stderr)
        os.remove(self.log)
        with open(os.path.join(self.canned, "dnsx"), "w") as f:
            f.write(CANNED["dnsx"])
        os.remove(os.path.join(self.canned, "naabu"))
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out2"})
        self.assertEqual((r.returncode, self.names()[-1]), (0, "naabu"), r.stderr)
        self.assertIn("ports found nothing; stopping", r.stderr)

    def test_the_documented_commands_are_the_ones_it_runs(self):
        # README.md's numbered list and the usage text name every command; with a wordlist and a resolver, orvel runs exactly them.
        with open(os.path.join(CONTROL, "README.md")) as f:
            readme = f.read()
        section = readme.split("## `orvel run", 1)[1].split("\n## ", 1)[0]
        documented = re.findall(r"^\d+\. `([^`]+)`", section, re.M)
        self.assertEqual([c.split()[0] for c in documented], [
            "subfinder", "dnsx", "alterx", "dnsx", "dnsx", "nuclei", "naabu", "httpx", "nmap", "katana"])
        r = self.orvel("help")
        for c in documented:
            self.assertIn(c, r.stdout, "usage lacks: " + c)
        words = self.words()
        r = self.orvel("run", "-r", "10.9.9.9", "example.test", env={"ORVEL_OUT": "out", "ORVEL_WORDS": words})
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [c.replace("out/", "").replace(words, "WORDLIST") for c in self.calls()]
        patterns = []
        for c in documented:
            p = re.escape(c).replace(re.escape("[-r RESOLVERS]"), r"-r \S+").replace("PORTS", r"\d+").replace("ADDRESS", r"[0-9.]+")
            patterns.append(re.compile("^" + p + "$"))
        # nmap runs once for each address with open ports: the documented line stands for both.
        want = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8, 9]
        self.assertEqual(len(calls), len(want), calls)
        for call, i in zip(calls, want):
            self.assertRegex(call, patterns[i])
        # The flags the README names are the ones the experts give each tool.
        text = "\n".join(documented)
        for flags in ("subfinder -dL domains.txt [-r RESOLVERS] -all", "-auto-wildcard", "alterx -l hosts.txt -enrich", "-a -cname -resp",
                      "-tags takeover", "-top-ports 1000", "-title -tech-detect -status-code -web-server -follow-host-redirects",
                      "nmap -sV -Pn -n --open", "-d 3 -jc -kf all -fs rdn"):
            self.assertIn(flags, text)
        for left_out in ("ffuf", "arjun", "gowitness"):
            self.assertNotIn(left_out, text)

    def test_run_without_a_target_is_a_usage_error(self):
        self.assertEqual(self.orvel("run").returncode, 2)

    def test_run_help_is_the_usage_and_starts_no_tool(self):
        for word in ("-h", "--help"):
            r = self.orvel("run", word, env={"ORVEL_OUT": "out"})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("run [-r RESOLVERS] TARGET...", r.stdout)
            self.assertEqual(self.calls(), [])

    def test_run_refuses_an_option_it_does_not_have(self):
        r = self.orvel("run", "example.test", "--fast", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("--fast is not an option of run", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_no_passive_leaves_subfinder_out(self):
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out", "ORVEL_NO_PASSIVE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("subfinder", self.names())
        self.assertIn("skipping subfinder", r.stderr)

    def test_run_needs_a_missing_tool_to_say_so(self):
        os.remove(os.path.join(self.bin, "katana"))
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out"})
        self.assertEqual(r.returncode, 127)
        self.assertIn("katana is not installed", r.stderr)
        os.remove(os.path.join(self.bin, "alterx"))
        r = self.orvel("run", "example.test", env={"ORVEL_OUT": "out2", "ORVEL_WORDS": self.words()})
        self.assertEqual(r.returncode, 127)
        self.assertIn("alterx is not installed", r.stderr)


class Stack(unittest.TestCase):
    def test_the_table_has_every_subcommand_once(self):
        rows = table()
        self.assertEqual({r[0]: r[1] for r in rows}, SUBS)
        for r in rows:
            self.assertEqual(len(r), 6, r)

    def test_the_wordlist_is_pinned_to_a_checksum_and_a_commit(self):
        rows = table(os.path.join(CONTROL, "words.tsv"))
        self.assertEqual([r[0] for r in rows], ["orvel-words.txt"])
        name, source, sha = rows[0]
        self.assertRegex(sha, r"^[0-9a-f]{64}$")
        self.assertRegex(source, r"^https://raw\.githubusercontent\.com/danielmiessler/SecLists/[0-9a-f]{40}/")
        # The commit the bench pins for the same project's lists.
        with open(os.path.join(ROOT, "bench", "tools.go")) as f:
            self.assertIn(source.split("/SecLists/")[1].split("/")[0], f.read())

    def test_the_pins_are_the_bench_pins(self):
        # The control's stack is the one the bench compares azhaq with: same versions, same checksums.
        with open(os.path.join(ROOT, "bench", "tools.go")) as f:
            go = f.read()
        pins = {m[0]: m[1:] for m in re.findall(r'\{"(\w+)", "([\d.]+)", "[^"]+", "[^"]+", "([0-9a-f]{64})"\}', go)}
        rows = {r[1]: r for r in table()}
        for tool in ("katana", "subfinder", "httpx", "dnsx", "naabu", "gau", "ffuf", "gowitness"):
            self.assertEqual((rows[tool][2], rows[tool][5]), pins[tool], tool)
        with open(os.path.join(ROOT, "bench", "params.go")) as f:
            self.assertIn('const arjunVersion = "%s"' % rows["arjun"][2], f.read())

    def test_every_download_is_pinned_to_a_checksum_and_a_version_in_its_url(self):
        for sub, tool, version, kind, source, sha in table():
            if kind in ("zip", "tgz", "bin"):
                self.assertRegex(sha, r"^[0-9a-f]{64}$", tool)
                self.assertIn(version, source, tool)
                self.assertTrue(source.startswith("https://github.com/"), tool)

    def test_the_readme_lists_the_same_versions(self):
        with open(os.path.join(CONTROL, "README.md")) as f:
            readme = f.read()
        for sub, tool, version, kind, source, sha in table():
            row = re.search(r"^\| `%s` \| %s \| (.*) \|$" % (sub, tool), readme, re.M)
            self.assertIsNotNone(row, "%s is not in the README's table" % sub)
            if version != "apt":
                self.assertTrue(row.group(1).startswith(version), (tool, row.group(1)))
        for claim in ("front end", "tools' own documentation applies", "no scope enforcement", "no request\nledger", "no safety features"):
            self.assertIn(claim, readme)

    def test_the_shell_scripts_parse(self):
        for f in ("orvel", "install-stack.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(CONTROL, f)]).returncode, 0, f)


def zip_of(name, data):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("LICENSE", "x")
        z.writestr(name, data)
    return b.getvalue()


def tgz_of(name, data):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for n, d in (("README", b"x"), (name, data)):
            info = tarfile.TarInfo(n)
            info.size = len(d)
            t.addfile(info, io.BytesIO(d))
    return b.getvalue()


class InstallStack(unittest.TestCase):
    """install-stack.sh against a table of local files (file:// URLs), no network."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dir = os.path.join(self.tmp, "bin")

    def fixture(self, wrong=None):
        rows = []
        for sub, tool, kind, pack in (("subs", "subfinder", "zip", zip_of), ("fuzz", "ffuf", "tgz", tgz_of), ("shots", "gowitness", "bin", lambda n, d: d)):
            blob = pack(tool, b"#!/bin/sh\necho %s 1.2.3\n" % tool.encode())
            path = os.path.join(self.tmp, "%s.%s" % (tool, kind))
            with open(path, "wb") as f:
                f.write(blob)
            sha = hashlib.sha256(blob).hexdigest() if tool != wrong else "0" * 64
            rows.append("\t".join((sub, tool, "1.2.3", kind, "file://" + path, sha)))
        table_path = os.path.join(self.tmp, "stack.tsv")
        with open(table_path, "w") as f:
            f.write("# a table\n" + "\n".join(rows) + "\n")
        return table_path

    def words_fixture(self, wrong=False):
        blob = b"www\napi\n"
        path = os.path.join(self.tmp, "words.src")
        with open(path, "wb") as f:
            f.write(blob)
        table_path = os.path.join(self.tmp, "words.tsv")
        with open(table_path, "w") as f:
            f.write("# a wordlist\norvel-words.txt\tfile://%s\t%s\n" % (path, "0" * 64 if wrong else hashlib.sha256(blob).hexdigest()))
        return table_path

    def install(self, table_path, words=None):
        return subprocess.run(["bash", os.path.join(CONTROL, "install-stack.sh"), self.dir], capture_output=True, text=True,
                              env=dict(os.environ, STACK=table_path, WORDS_TABLE=words or self.words_fixture()))

    def test_installs_the_tools_orvel_its_readme_and_the_table(self):
        r = self.install(self.fixture())
        self.assertEqual(r.returncode, 0, r.stderr)
        for tool in ("subfinder", "ffuf", "gowitness", "orvel"):
            self.assertTrue(os.access(os.path.join(self.dir, tool), os.X_OK), tool)
        for f in ("orvel-README.md", "orvel-stack.tsv", "orvel-words.txt"):
            self.assertTrue(os.path.exists(os.path.join(self.dir, f)), f)
        with open(os.path.join(self.dir, "orvel-words.txt")) as f:
            self.assertEqual(f.read(), "www\napi\n")
        self.assertEqual(subprocess.run([os.path.join(self.dir, "ffuf")], capture_output=True, text=True).stdout, "ffuf 1.2.3\n")
        self.assertTrue(r.stdout.startswith("install-stack: subfinder 1.2.3"), r.stdout)
        self.assertIn("orvel 0.1.0", r.stdout)
        with open(os.path.join(self.dir, "orvel-README.md")) as f, open(os.path.join(CONTROL, "README.md")) as g:
            self.assertEqual(f.read(), g.read())

    def test_a_checksum_that_does_not_match_stops_the_install(self):
        r = self.install(self.fixture(wrong="ffuf"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ffuf: checksum mismatch", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "ffuf")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "orvel")))

    def test_a_wordlist_whose_checksum_does_not_match_stops_the_install(self):
        r = self.install(self.fixture(), words=self.words_fixture(wrong=True))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("orvel-words.txt: checksum mismatch", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "orvel-words.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "orvel")))

    def test_no_directory_is_a_usage_error(self):
        self.assertNotEqual(subprocess.run(["bash", os.path.join(CONTROL, "install-stack.sh")], capture_output=True).returncode, 0)

    def test_the_real_table_is_what_it_reads_by_default(self):
        with open(os.path.join(CONTROL, "install-stack.sh")) as f:
            text = f.read()
        self.assertIn('stack=${STACK:-$here/stack.tsv}', text)
        self.assertIn('words=${WORDS_TABLE:-$here/words.tsv}', text)


class RunSh(unittest.TestCase):
    """run.sh trial NAME control samples=4 tags the commit with the words as the tag's first line."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        t = self.tmp
        self.git_env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        subprocess.run(["git", "init", "-q", "--bare", os.path.join(t, "origin.git")], check=True)
        subprocess.run(["git", "init", "-q", os.path.join(t, "work")], check=True)
        for cmd in (["remote", "add", "origin", os.path.join(t, "origin.git")], ["commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(["git", "-C", os.path.join(t, "work"), *cmd], check=True, env=self.git_env)
        os.makedirs(os.path.join(t, "stub"))
        with open(os.path.join(t, "stub", "age"), "w") as f:  # age -a -r KEY FILE: the file, armored by a stub
            f.write("#!/bin/sh\nfor a; do f=$a; done\ncat \"$f\"\n")
        os.chmod(os.path.join(t, "stub", "age"), 0o755)
        os.makedirs(os.path.join(t, "codex"))
        with open(os.path.join(t, "codex", "auth.json"), "w") as f:
            f.write("{}\n")

    def run_sh(self, *args):
        env = dict(self.git_env, PATH=os.path.join(self.tmp, "stub") + ":" + os.environ["PATH"], CODEX_HOME=os.path.join(self.tmp, "codex"))
        return subprocess.run(["bash", os.path.join(HERE, "run.sh"), *args], capture_output=True, text=True, env=env, cwd=os.path.join(self.tmp, "work"))

    def tag_subject(self, tag):
        r = subprocess.run(["git", "-C", os.path.join(self.tmp, "origin.git"), "for-each-ref", "--format=%(contents:subject)", "refs/tags/" + tag],
                           capture_output=True, text=True)
        return r.stdout.strip()

    def test_control_is_an_allowed_trial_kind(self):
        r = self.run_sh("trial", "control1", "control", "samples=4")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tag_subject("trial-control1"), "control samples=4")

    def test_the_persona_word_goes_into_the_tag(self):
        for kind in ("gate", "baseline"):
            r = self.run_sh("trial", "p-" + kind, kind, "samples=2", "persona=allinone")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.tag_subject("trial-p-" + kind), "%s samples=2 persona=allinone" % kind)

    def test_the_other_kinds_still_work_and_an_unknown_one_does_not(self):
        for kind in ("gate", "baseline", "switch", "research", "hunter"):
            self.assertEqual(self.run_sh("trial", "k-" + kind, kind).returncode, 0, kind)
        r = self.run_sh("trial", "bad", "controls")
        self.assertEqual(r.returncode, 2)
        self.assertIn("control", r.stderr)


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, ".github", "workflows", "trial.yml")) as f:
            cls.text = f.read()
        parts = re.split(r"^  ([a-z][\w-]*):\n", cls.text.split("\njobs:\n", 1)[1], flags=re.M)
        cls.jobs = dict(zip(parts[1::2], parts[2::2]))

    def test_the_kind_job_maps_control(self):
        self.assertIn("control) kind=control ;;", self.jobs["kind"])
        self.assertIn("1 | 2 | 3 | 4)", self.jobs["kind"])  # samples=N as for gate

    def test_the_gate_jobs_run_for_control_and_build_does_not(self):
        self.assertIn("needs.kind.outputs.kind == 'gate'", self.jobs["build"])
        self.assertNotIn("control", self.jobs["build"])
        for job in ("gate-a", "gate-b"):
            body = self.jobs[job]
            cond = re.search(r"^    if: (.*)$", body, re.M).group(1)
            self.assertIn("needs.kind.outputs.kind == 'gate'", cond)
            self.assertIn("needs.kind.outputs.kind == 'control'", cond)
            self.assertIn("needs.build.result == 'skipped'", cond)  # build is skipped for control
            self.assertIn("needs.build.result == 'success'", cond)  # and a failed build still stops the gate
            self.assertNotIn("!=", cond)
            self.assertIn("max-parallel: 2", body)
            self.assertIn("samples_json", body)

    def test_the_gate_steps_run_for_gate_only_and_orvel_for_control_only(self):
        for job in ("gate-a", "gate-b"):
            body = self.jobs[job]
            steps = re.split(r"^      - ", body.split("\n    steps:\n", 1)[1], flags=re.M)[1:]
            by = {}
            for st in steps:
                m = re.match(r"(?:name: (.+)|uses: (.+))\n", st)
                by[m.group(1) or m.group(2)] = st
            for gate_only in ("azhaq", "actions/download-artifact@v7", "sigstore/cosign-installer@v3"):
                self.assertIn("if: needs.kind.outputs.kind == 'gate'", by[gate_only], (job, gate_only))
            self.assertIn("if: needs.kind.outputs.kind == 'control'", by["orvel"])
            self.assertIn(".github/ci/control/install-stack.sh \"$HOME/trial/bin\"", by["orvel"])
            order = list(by)
            self.assertLess(order.index("orvel"), order.index("codex"))
            self.assertLess(order.index("orvel"), order.index("isolate"))
            for shared in ("codex", "part", "heartbeat", "isolate", "remove the source", "review", "publish"):
                self.assertNotIn("if: needs.kind", by[shared].split("run:")[0].split("env:")[0], (job, shared))

    def steps(self, job):
        by = {}
        for st in re.split(r"^      - ", self.jobs[job].split("\n    steps:\n", 1)[1], flags=re.M)[1:]:
            m = re.match(r"(?:name: (.+)|uses: (.+))\n", st)
            by[m.group(1) or m.group(2)] = st
        return by

    def test_the_gate_reviewers_get_the_pinned_stack_before_azhaq_and_the_control_is_unchanged(self):
        install = '.github/ci/control/install-stack.sh "$HOME/trial/bin"'
        for job in ("gate-a", "gate-b"):
            by = self.steps(job)
            self.assertIn("if: needs.kind.outputs.kind == 'gate'", by["stack"], job)
            self.assertIn(install, by["stack"], job)
            self.assertNotIn("azhaq", by["stack"].split("run:")[1], job)
            self.assertNotIn("orvel.version", by["stack"], job)  # only the control records orvel's version
            order = list(by)
            self.assertLess(order.index("stack"), order.index("azhaq"), job)  # azhaq's install comes last, as it was
            self.assertLess(order.index("stack"), order.index("isolate"), job)
            self.assertEqual(by["stack"].count("install-stack.sh"), 2, job)  # the comment names it, the run calls it
            self.assertIn(install, by["orvel"], job)
            self.assertIn("if: needs.kind.outputs.kind == 'control'", by["orvel"], job)
            self.assertEqual(by["azhaq"].count("install-stack"), 0, job)
        # The baseline shares the gate's brief (part A, usual tools only), so it has the same tools, and no azhaq.
        by = self.steps("baseline")
        self.assertIn(install, by["stack"])
        self.assertNotIn("if:", by["stack"].split("run:")[0])
        self.assertNotIn("azhaq", by["stack"].split("run:")[1])
        order = list(by)
        self.assertLess(order.index("stack"), order.index("isolate"))
        self.assertNotIn("azhaq", order)
        # The other kinds do not get it.
        for job in ("switch", "work"):
            if job in self.jobs:
                self.assertNotIn("install-stack", self.jobs[job], job)

    def test_the_stack_table_has_no_azhaq_row_so_it_cannot_overwrite_azhaq(self):
        for _, tool, *_ in table():
            self.assertNotEqual(tool, "azhaq")
        with open(os.path.join(CONTROL, "install-stack.sh")) as f:
            installs = re.findall(r'"\$dir/([^"]+)"', f.read())
        self.assertNotIn("azhaq", installs)

    def test_the_review_and_the_records_use_the_control_kinds(self):
        for job, part in (("gate-a", "a"), ("gate-b", "b")):
            body = self.jobs[job]
            self.assertIn('render_brief.py" control-%s "$(cat "$HOME/ci/orvel.version")"' % part, body)
            self.assertIn('render_brief.py" gate-%s "$(cat "$HOME/ci/azhaq.version")"' % part, body)
            self.assertIn("cand=azhaq; kind=gate-%s" % part, body)
            self.assertIn("cand=orvel; kind=control-%s" % part, body)
            self.assertIn('name=%s$([ "$SAMPLES" != 1 ]' % part, body)  # the same part names and publish paths
            self.assertIn('"trial/$GITHUB_REF_NAME/${{ steps.part.outputs.name }}"', body)
        # part B's lab source is the gate's, untouched by kind
        lab = self.jobs["gate-b"].split("- name: lab source")[1].split("- name: part")[0]
        self.assertNotIn("KIND", lab)
        self.assertNotIn("control", lab)

    def test_the_job_names_stay_gate_and_say_control_for_control(self):
        for job, part in (("gate-a", "a"), ("gate-b", "b")):
            self.assertIn("name: ${{ needs.kind.outputs.kind == 'control' && 'control-%s' || 'gate-%s' }} (${{ matrix.sample }})" % (part, part), self.jobs[job])

    def test_the_kind_job_reads_the_persona_for_gate_and_baseline_only(self):
        kind = self.jobs["kind"]
        self.assertIn("persona: ${{ steps.k.outputs.persona }}", self.text.split("\n  build:")[0])
        self.assertIn('case " $msg " in *" persona="*)', kind)
        self.assertIn("allinone) ;;", kind)
        self.assertIn("gate | baseline) ;;", kind)
        self.assertIn('echo "persona=$persona" >> "$GITHUB_OUTPUT"', kind)
        self.assertIn("persona=$persona is not valid", kind)

    def test_the_persona_reaches_the_brief_and_the_records_of_every_gate_kind(self):
        for job in ("gate-a", "gate-b", "baseline"):
            body = self.jobs[job]
            self.assertIn("PERSONA: ${{ needs.kind.outputs.persona }}", body, job)
            renders = re.findall(r'render_brief\.py" (?:control|gate|baseline)[^\n]*', body)
            self.assertTrue(renders, job)
            for line in renders:
                self.assertIn('${PERSONA:+--persona "$PERSONA"} > "$HOME/ci/brief.md"', line, job)
            self.assertRegex(body, r'scores\.py" extract[^\n]*--persona "\$\{PERSONA:-stack\}"')
        # The older kinds have no persona.
        for job in ("switch", "work"):
            if job in self.jobs:
                self.assertNotIn("PERSONA", self.jobs[job], job)


if __name__ == "__main__":
    unittest.main()
