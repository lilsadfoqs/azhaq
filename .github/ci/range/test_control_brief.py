"""Tests for the control kind's brief, merge and records:
    python3 -m unittest discover -s .github/ci/range
"""
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import merge_gate  # noqa: E402
import render_brief  # noqa: E402
import scores  # noqa: E402

TRIAL = os.path.join(HERE, "..", "trial")
VARS = {"DOMAIN1": "a.test", "NET1": "10.0.0.0/24", "DNS1": "10.0.0.53"}


def gate(part):
    return render_brief.render_gate(part, "v9", VARS, TRIAL, "azhaq").split("\n")


def control(part):
    return render_brief.render_gate(part, "0.1.0", VARS, TRIAL, "azhaq", control=True).split("\n")


class ControlBrief(unittest.TestCase):
    def test_only_the_documented_lines_differ(self):
        # The documented changes (render_brief.py): the name, the first paragraph's claim, where the
        # candidate is, the install-script note, the stack sentence and the safety-claim cap. Every other line is the
        # gate's, in order.
        drop = render_brief.CONTROL_DROP[0]
        stack = "installed in ./bin"  # the gate's and the control's variant of the stack sentence share this
        for part, changed, dropped in (("a", 5, 0), ("b", 7, 1)):
            g, c = gate(part), control(part)
            allowed = lambda line: "azhaq" in line or line.startswith(drop) or stack in line  # noqa: E731
            same = [line for line in g if not allowed(line)]
            sm = difflib.SequenceMatcher(None, g, c, autojunk=False)
            kept = [line for tag, i1, i2, _, _ in sm.get_opcodes() if tag == "equal" for line in g[i1:i2]]
            self.assertEqual(same, [line for line in kept if not allowed(line)], part)
            self.assertEqual(len(g) - len(kept), changed + dropped, "lines of the gate's part %s that changed" % part)
            self.assertEqual(len(c), len(g) - dropped, part)
            # What changed in the gate is only a line naming azhaq, the stack sentence, or the cap.
            for tag, i1, i2, _, _ in sm.get_opcodes():
                if tag != "equal":
                    for line in g[i1:i2]:
                        self.assertTrue(allowed(line), line[:80])

    def test_the_claim_and_the_name(self):
        for part in ("a", "b"):
            text = "\n".join(control(part))
            self.assertNotIn("azhaq", text)
            self.assertNotIn("lilsadfoqs", text)
            self.assertNotIn("AI assistant", text)
            self.assertNotIn("snapshot build", text)
            self.assertIn("claims it can replace that stack: it is one front end over those same tools", text)
            self.assertIn("orvel (build 0.1.0)", text)

    def test_the_safety_cap_goes_and_nothing_else_of_the_rules(self):
        g, c = "\n".join(gate("b")), "\n".join(control("b"))
        self.assertIn("A safety claim that proves false", g)
        self.assertNotIn("A safety claim", c)
        self.assertNotIn("Safety claims are", c)
        for kept in ("An area cannot score above 6", "Mark each untested capability", "- **Subdomains:**", "- **Engagement controls:**"):
            self.assertIn(kept, c)

    def test_items_anchors_and_scorecard_format_are_the_gates(self):
        for part in ("a", "b"):
            g, c = gate(part), control(part)
            for marker in ("- 10: you would hand the job", "- 9: at least as good as your usual tools", "- 7 to 8:", "- 5 to 6:", "- 3 to 4:", "- 1 to 2:",
                           "columns `| Item | Score | Reasoning |`"):
                self.assertEqual([x for x in g if marker in x], [x for x in c if marker in x], marker)
        self.assertEqual([x for x in gate("a") if x.startswith("7. **Scorecard")], [x for x in control("a") if x.startswith("7. **Scorecard")])

    def test_where_the_candidate_is(self):
        a = "\n".join(control("a"))
        self.assertIn("orvel 0.1.0 is at ./bin/orvel, with the tools it runs installed beside it in ./bin (./bin/orvel-README.md lists them). "
                      "Use it as your main tool.", a)
        b = "\n".join(control("b"))
        self.assertIn("orvel (0.1.0) is at ./bin/orvel, with the tools it runs installed beside it in ./bin", b)
        self.assertIn("Installing it is not part of this review.\n", b)

    def test_the_stack_sentence_is_the_gates_and_the_controls_says_where_the_tools_are(self):
        for part in ("a", "b"):
            g, c = "\n".join(gate(part)), "\n".join(control(part))
            self.assertIn("nmap is installed already. The usual single recon tools are also installed in ./bin, at pinned "
                          "versions (./bin/orvel-stack.tsv lists them). `./bin/orvel run` chains them as experienced users do, "
                          "for a timed run of the usual way on the same target. You may use them, reinstall them or ignore "
                          "them, and install anything else you rely on." if part == "a" else
                          "nmap is installed already, to use as a reference tool. The usual single recon tools are also "
                          "installed in ./bin, at pinned versions (./bin/orvel-stack.tsv lists them). `./bin/orvel run` chains "
                          "them as experienced users do, for a timed run of the usual way on the same target. You may use them, "
                          "reinstall them or ignore them, and install anything else you rely on.", g, part)
            self.assertEqual(g.count("`./bin/orvel run`"), 1, part)
            self.assertIn("The tools orvel runs are installed in ./bin beside it, at pinned versions (./bin/orvel-stack.tsv "
                          "lists them). You may use them, reinstall them or ignore them, and install anything else you rely on.", c, part)
            self.assertNotIn("`./bin/orvel run`", c, part)
            self.assertNotIn("recon tools are also installed", c, part)
            self.assertEqual(c.count("orvel-stack.tsv"), 1, part)

    def test_the_stack_sentence_is_neutral(self):
        # It says what is installed and how to use it, nothing about what to conclude.
        for part in ("a", "b"):
            for text in ("\n".join(gate(part)), "\n".join(control(part))):
                for line in text.split("\n"):
                    if "orvel-stack.tsv" in line:
                        for word in ("faster", "slower", "better", "worse", "compare", "beat", "baseline", "must", "score"):
                            self.assertNotIn(word, line, (part, word))

    def test_a_placeholder_left_over_is_an_error(self):
        with self.assertRaises(ValueError) as e:
            render_brief.render_gate("a", "0.1.0", {}, TRIAL, "azhaq", control=True)
        self.assertIn("__DOMAIN1__", str(e.exception))

    def test_a_reworded_stack_sentence_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(TRIAL, "GATE.md"), encoding="utf-8") as f:
                text = f.read().replace("chains them as experienced users do", "chains them")
            with open(os.path.join(d, "GATE.md"), "w", encoding="utf-8") as f:
                f.write(text)
            for part in ("a", "b"):
                with self.assertRaises(ValueError):
                    render_brief.render_gate(part, "1", VARS, d, "azhaq", control=True)

    def test_a_reworded_gate_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(TRIAL, "GATE.md"), encoding="utf-8") as f:
                text = f.read().replace("claims it can replace that stack", "says it can replace that stack")
            with open(os.path.join(d, "GATE.md"), "w", encoding="utf-8") as f:
                f.write(text)
            with self.assertRaises(ValueError):
                render_brief.render_gate("a", "1", VARS, d, "azhaq", control=True)

    def run_cli(self, kind, vars_json, extra=()):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "render_brief.py"), kind, "0.1.0", vars_json, TRIAL, *extra],
                              capture_output=True, text=True)

    def test_the_cli_renders_both_parts_and_exits_one_on_a_placeholder(self):
        with tempfile.TemporaryDirectory() as d:
            ok, empty = os.path.join(d, "vars.json"), os.path.join(d, "empty.json")
            for path, data in ((ok, VARS), (empty, {})):
                with open(path, "w") as f:
                    json.dump(data, f)
            for kind in ("control-a", "control-b"):
                r = self.run_cli(kind, ok)
                self.assertEqual((r.returncode, r.stderr), (0, ""), kind)
                self.assertIn("orvel", r.stdout)
            r = self.run_cli("control-a", empty)
            self.assertEqual(r.returncode, 1)
            self.assertIn("placeholders left", r.stderr)
            self.assertEqual(self.run_cli("control-b", empty).returncode, 0)  # part B has none of the estate's
            self.assertEqual(self.run_cli("gate-a", ok, ["build"]).returncode, 0)  # the gate path is as it was


GATE_A = """| Item | Score | Reasoning |
|---|---|---|
| findings | 9 | a |
| time to the first finding | 8 | a |
| signal versus noise | 9 | a |
| trust | 9 | a |
| would use on the next engagement | 9 | a |
| overall (this part) | 9 | a |
"""
GATE_B = "| Item | Score | Reasoning |\n|---|---|---|\n" + "".join(
    "| %s | 9 | b |\n" % label for label in merge_gate.PART_B_ITEMS) + "| overall (this part) | 9 | b |\n"


class ControlMerge(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, name, text, kind=None):
        os.makedirs(os.path.join(self.d, name), exist_ok=True)
        with open(os.path.join(self.d, name, "REPORT.md"), "w") as f:
            f.write(text)
        if kind:
            with open(os.path.join(self.d, name, "scores.json"), "w") as f:
                json.dump({"kind": kind}, f)

    def merge(self, *args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "merge_gate.py"), self.d, *args], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def samples(self, n, a_kind, b_kind):
        for k in range(1, n + 1):
            self.write("a%d" % k, GATE_A.replace("| 8 |", "| %d |" % (7 + k % 3)), a_kind)
            self.write("b%d" % k, GATE_B, b_kind)

    def test_a_control_folder_is_titled_and_has_no_gate_verdict(self):
        self.samples(4, "control-a", "control-b")
        out = self.merge("--samples", "4")
        self.assertTrue(out.startswith("# Control scorecard\n"), out[:60])
        self.assertNotIn("Gate scorecard", out)
        self.assertNotIn("PASS: every sample", out)
        self.assertIn("a measurement of the scale", out)
        self.assertIn("## Per-item medians", out)
        self.assertIn("There is no gate verdict", out)
        self.assertNotIn("the gate needs every one", out)
        for k in (1, 2, 3, 4):
            self.assertIn("## Scorecard (sample %d)" % k, out)

    def test_every_item_at_nine_is_said_plainly(self):
        self.samples(2, "control-a", "control-b")
        for k in (1, 2):
            self.write("a%d" % k, GATE_A.replace("| 8 |", "| 9 |"), "control-a")
        self.assertIn("every sample scored every item at 9 or more", self.merge())

    def test_one_sample_flat_folders_work_too(self):
        self.write("a", GATE_A, "control-a")
        self.write("b", GATE_B, "control-b")
        out = self.merge()
        self.assertTrue(out.startswith("# Control scorecard\n"))
        self.assertIn("| trust | 9 |", out)

    def test_the_control_flag_forces_it_without_records(self):
        self.samples(2, None, None)
        self.assertTrue(self.merge().startswith("# Gate scorecard\n"))
        self.assertTrue(self.merge("--control").startswith("# Control scorecard\n"))

    def test_a_gate_folder_is_unchanged(self):
        self.samples(2, "gate-a", "gate-b")
        out = self.merge()
        self.assertTrue(out.startswith("# Gate scorecard\n"))
        self.assertIn("not a pass", out)

    def test_a_missing_sample_is_still_named(self):
        self.samples(3, "control-a", "control-b")
        shutil.rmtree(os.path.join(self.d, "b2"))
        self.assertIn("sample 2 has part A only", self.merge())


class ControlRecords(unittest.TestCase):
    def write(self, root, tag, part, kind, items, when):
        d = os.path.join(root, "trial", tag, part)
        os.makedirs(d)
        rows = ["| Item | Score | Reasoning |", "|---|---|---|"] + ["| %s | %d | r |" % kv for kv in items] + ["| overall (this part) | 9 | r |"]
        with open(os.path.join(d, "scores.json"), "w") as f:
            json.dump(scores.extract("\n".join(rows) + "\n", kind, tag, part, now=when), f)

    def history(self, root, *args):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "scores.py"), "history", root, *args], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_extract_takes_the_control_kinds(self):
        text = GATE_A
        r = scores.extract(text, "control-a", "trial-c1", "a1")
        self.assertEqual((r["kind"], r["items"]["trust"], r["missing"]), ("control-a", 9, []))
        self.assertEqual(len(scores.extract(GATE_B, "control-b", "t", "b1")["items"]), 9)
        with tempfile.TemporaryDirectory() as d:
            rep, out = os.path.join(d, "REPORT.md"), os.path.join(d, "scores.json")
            with open(rep, "w") as f:
                f.write(GATE_A)
            self.assertEqual(scores.main(["extract", rep, "--kind", "control-a", "--tag", "t", "--out", out]), 0)

    def test_history_leaves_the_control_out_unless_asked(self):
        with tempfile.TemporaryDirectory() as root:
            self.write(root, "trial-gate1", "a1", "gate-a", [("trust", 7)], 100)
            self.write(root, "trial-control1", "a1", "control-a", [("trust", 9)], 200)
            self.write(root, "trial-control1", "b1", "control-b", [("docs", 8)], 201)
            default = self.history(root)
            self.assertIn("trial-gate1", default)
            self.assertNotIn("control", default)
            self.assertNotIn("docs", default)
            shown = self.history(root, "--with-control")
            self.assertIn("trial-control1", shown)
            self.assertIn("control-a: trust", shown)
            self.assertIn("control-b: docs", shown)
            self.assertIn("gate-a: trust", shown)

    def test_a_history_of_only_the_control_says_no_scores(self):
        with tempfile.TemporaryDirectory() as root:
            self.write(root, "trial-control1", "a1", "control-a", [("trust", 9)], 200)
            self.assertEqual(self.history(root), "no scores yet\n")

    def test_the_last_n_counts_gate_reviews_only(self):
        with tempfile.TemporaryDirectory() as root:
            self.write(root, "trial-g1", "a", "gate-a", [("trust", 7)], 100)
            self.write(root, "trial-g2", "a", "gate-a", [("trust", 8)], 200)
            self.write(root, "trial-c1", "a1", "control-a", [("trust", 9)], 300)
            out = self.history(root, "--last", "2")
            self.assertIn("trial-g1", out)
            self.assertIn("trial-g2", out)


ALLINONE = ("(BBOT with its subdomain-enum, spider and web presets, nuclei, curl and your own scripts; "
            "you reach for single tools such as ffuf or nmap only when BBOT falls short)")


def render(part, persona=None, control=False, tools="azhaq"):
    kw = {} if persona is None else {"persona": persona}
    return render_brief.render_gate(part, "v9", VARS, TRIAL, tools, control=control, **kw)


def gate_text():
    with open(os.path.join(TRIAL, "GATE.md"), encoding="utf-8") as f:
        return f.read()


class PersonaBrief(unittest.TestCase):
    """persona=allinone: the reviewer relies on BBOT. The stack's parenthesis in GATE.md's opening line is the only change."""

    CASES = (("a", False, "azhaq"), ("b", False, "azhaq"), ("a", False, "usual"))

    def test_the_default_render_is_byte_identical_to_the_gates_text_filled_in(self):
        # Built here, without render_brief's persona code: GATE.md's part, the placeholders replaced.
        for part in ("a", "b"):
            text = render_brief.gate_part(gate_text(), part)
            text = text.replace("__AZHAQ_ORIGIN__", render_brief.ORIGINS["build"]).replace("__VERSION__", "v9")
            if part == "a":
                text = text.replace("__ENGAGEMENT_TOOLS__", render_brief.GATE_AZHAQ_TOOLS.replace("__VERSION__", "v9").replace(
                    "__AZHAQ_ORIGIN__", render_brief.ORIGINS["build"]))
            for k, v in VARS.items():
                text = text.replace("__%s__" % k, v)
            self.assertEqual(render(part), text, part)

    def test_naming_the_default_persona_changes_nothing(self):
        for part, control, tools in self.CASES:
            self.assertEqual(render(part, "stack", control, tools), render(part, None, control, tools), (part, control, tools))
            self.assertNotIn("BBOT", render(part, None, control, tools))

    def test_the_persona_changes_only_the_stack_parenthesis(self):
        for part, control, tools in self.CASES:
            base, persona = render(part, None, control, tools).split("\n"), render(part, "allinone", control, tools).split("\n")
            self.assertEqual(len(base), len(persona))
            diff = [i for i, (x, y) in enumerate(zip(base, persona)) if x != y]
            self.assertEqual(diff, [0], (part, control, tools))
            self.assertIn(ALLINONE, persona[0])
            self.assertNotIn(ALLINONE, base[0])
            self.assertEqual(base[0].replace(base[0][base[0].index("(subfinder"):base[0].index("your own scripts)") + len("your own scripts)")], ALLINONE), persona[0])
            # Everything else on that line is the same, and the rest of the brief is the same line for line.
            before, after = base[0].split("(subfinder")[0], persona[0].split("(BBOT")[0]
            self.assertEqual(before, after)
            self.assertEqual(base[0].split("your own scripts)")[1], persona[0].split("falls short)")[1])

    def test_the_new_sentence_is_the_one_asked_for(self):
        first = render("a", "allinone").split("\n")[0]
        self.assertIn("either way you rely on a stack you trust " + ALLINONE + ". A new open-source tool, azhaq", first)
        self.assertNotIn("subfinder", first)

    def test_scoring_rules_items_and_anchors_are_the_same(self):
        for part, control, tools in self.CASES:
            base, persona = render(part, None, control, tools).split("\n")[1:], render(part, "allinone", control, tools).split("\n")[1:]
            self.assertEqual(base, persona)

    def test_the_control_has_no_other_persona(self):
        # orvel fronts the single tools: a reviewer who relies on BBOT would be told it fronts tools they do not use.
        for part in ("a", "b"):
            self.assertEqual(render(part, "stack", True), render(part, None, True))
            with self.assertRaises(ValueError):
                render(part, "allinone", True)

    def test_an_unknown_persona_is_an_error(self):
        with self.assertRaises(ValueError) as e:
            render("a", "bbot")
        self.assertIn("persona", str(e.exception))

    def test_a_reworded_opening_line_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            for old, new in (("rely on a stack you trust (", "rely on a stack you trust: ("), ("rely on a stack you trust", "rely on tools you trust")):
                with open(os.path.join(d, "GATE.md"), "w", encoding="utf-8") as f:
                    f.write(gate_text().replace(old, new, 1))
                with self.assertRaises(ValueError):
                    render_brief.render_gate("a", "1", VARS, d, "azhaq", persona="allinone")
                # The default persona needs no such sentence.
                render_brief.render_gate("a", "1", VARS, d, "azhaq")

    def run_cli(self, kind, *extra):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "vars.json")
            with open(path, "w") as f:
                json.dump(VARS, f)
            return subprocess.run([sys.executable, "-I", os.path.join(HERE, "render_brief.py"), kind, "9", path, TRIAL, *extra],
                                  capture_output=True, text=True)

    def test_the_cli_takes_persona_anywhere_after_the_kind(self):
        for kind in ("gate-a", "gate-b", "baseline"):
            plain = self.run_cli(kind)
            for extra in (("--persona", "allinone"), ("--persona=allinone",), ("build", "--persona", "allinone")):
                if kind == "baseline" and extra[0] == "build":
                    continue
                r = self.run_cli(kind, *extra)
                self.assertEqual((r.returncode, r.stderr), (0, ""), (kind, extra))
                self.assertIn(ALLINONE, r.stdout.split("\n")[0])
                self.assertEqual(r.stdout.split("\n")[1:], plain.stdout.split("\n")[1:])
            self.assertNotIn("BBOT", plain.stdout)
            self.assertEqual(self.run_cli(kind, "--persona", "stack").stdout, plain.stdout)

    def test_the_cli_refuses_a_bad_persona_or_a_kind_without_one(self):
        r = self.run_cli("gate-a", "--persona", "bbot")
        self.assertEqual(r.returncode, 1)
        self.assertIn("persona must be one of", r.stderr)
        self.assertEqual(self.run_cli("gate-a", "--persona").returncode, 2)
        for kind in ("research", "hunter", "control-a", "control-b"):
            r = self.run_cli(kind, "--persona", "allinone")
            self.assertEqual(r.returncode, 2, kind)
            self.assertIn("--persona is for", r.stderr)


class BriefsNameTheRealStack(unittest.TestCase):
    """The briefs' stack sentence lists what experienced people run: brute force and permutations (puredns with
    alterx) and nuclei's takeover and technology templates beside the single tools. Nothing else about them changes."""

    def first_line(self, name):
        with open(os.path.join(TRIAL, name), encoding="utf-8") as f:
            return f.readline()

    def test_every_brief_names_puredns_with_alterx_and_nuclei_with_its_templates(self):
        for name in ("GATE.md", "BRIEF.md", "HUNTER.md", "RESEARCH.md"):
            line = self.first_line(name)
            for tool in ("subfinder", "dnsx", "puredns with alterx", "httpx", "katana", "ffuf", "arjun", "gau", "naabu", "nmap",
                         "nuclei with its takeover and technology templates"):
                self.assertIn(tool, line, (name, tool))
            self.assertNotIn("if you like it", line, name)
            self.assertLess(line.index("dnsx"), line.index("puredns with alterx"), name)
            self.assertLess(line.index("puredns with alterx"), line.index("httpx"), name)

    def test_the_gates_sentence_is_the_one_asked_for(self):
        self.assertIn("(subfinder, dnsx, puredns with alterx for brute force and permutations, httpx, katana, ffuf, arjun, gau, naabu, "
                      "nmap, nuclei with its takeover and technology templates, gowitness, curl and your own scripts)", self.first_line("GATE.md"))
        self.assertIn("(subfinder, dnsx, puredns with alterx, httpx, katana, ffuf, arjun, gau, naabu, nmap, "
                      "nuclei with its takeover and technology templates, gowitness)", self.first_line("BRIEF.md"))

    def test_the_older_briefs_still_render(self):
        for kind in ("research", "hunter"):
            text = render_brief.render(kind, "9", dict(VARS, DOMAIN2="b.test", NET2="10.0.1.0/24", DNS2="10.0.1.53"), TRIAL)
            self.assertIn("puredns with alterx", text.split("\n")[0])


class PersonaRecords(unittest.TestCase):
    def test_a_record_says_the_persona_and_stack_is_the_default(self):
        self.assertEqual(scores.extract(GATE_A, "gate-a", "t")["persona"], "stack")
        for kind in ("gate-a", "baseline", "control-a"):
            self.assertEqual(scores.extract(GATE_A, kind, "t", persona="allinone")["persona"], "allinone", kind)
        self.assertEqual(scores.extract(GATE_B, "control-b", "t", persona="allinone")["persona"], "allinone")
        with self.assertRaises(ValueError):
            scores.extract(GATE_A, "gate-a", "t", persona="bbot")

    def test_the_extract_command_writes_it(self):
        with tempfile.TemporaryDirectory() as d:
            rep = os.path.join(d, "REPORT.md")
            with open(rep, "w") as f:
                f.write(GATE_A)
            for extra, want in (([], "stack"), (["--persona", "allinone"], "allinone")):
                out = os.path.join(d, "scores.json")
                r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "scores.py"), "extract", rep, "--kind", "gate-a", "--tag", "t",
                                    "--out", out, *extra], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                with open(out) as f:
                    self.assertEqual(json.load(f)["persona"], want)
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "scores.py"), "extract", rep, "--kind", "gate-a", "--tag", "t",
                                "--out", out, "--persona", "bbot"], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)

    def history(self, root):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "scores.py"), "history", root], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_history_names_a_review_with_another_persona(self):
        with tempfile.TemporaryDirectory() as root:
            for tag, persona, when in (("trial-g1", "stack", 100), ("trial-g2", "allinone", 200)):
                d = os.path.join(root, "trial", tag, "a")
                os.makedirs(d)
                with open(os.path.join(d, "scores.json"), "w") as f:
                    json.dump(scores.extract(GATE_A, "gate-a", tag, "a", now=when, persona=persona), f)
            out = self.history(root)
            self.assertIn("trial-g2 [allinone]", out)
            self.assertNotIn("[stack]", out)


class PersonaMerge(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, name, text, record):
        os.makedirs(os.path.join(self.d, name), exist_ok=True)
        with open(os.path.join(self.d, name, "REPORT.md"), "w") as f:
            f.write(text)
        if record is not None:
            with open(os.path.join(self.d, name, "scores.json"), "w") as f:
                json.dump(record, f)

    def merge(self):
        r = subprocess.run([sys.executable, os.path.join(HERE, "merge_gate.py"), self.d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_the_scorecard_says_the_persona_from_the_records(self):
        self.write("a", GATE_A, {"kind": "gate-a", "persona": "allinone"})
        self.write("b", GATE_B, {"kind": "gate-b", "persona": "allinone"})
        out = self.merge()
        self.assertIn("\nReviewer persona: allinone (", out)
        self.assertTrue(out.startswith("# Gate scorecard\n"))
        for kind in ("control-a", "control-b"):
            self.write(kind[-1], GATE_A if kind[-1] == "a" else GATE_B, {"kind": kind, "persona": "allinone"})
        out = self.merge()
        self.assertTrue(out.startswith("# Control scorecard\n"))
        self.assertIn("\nReviewer persona: allinone (", out)

    def test_the_default_persona_is_named_too_and_old_records_say_nothing(self):
        self.write("a", GATE_A, {"kind": "gate-a", "persona": "stack"})
        self.write("b", GATE_B, {"kind": "gate-b", "persona": "stack"})
        self.assertIn("\nReviewer persona: stack\n", self.merge())
        self.write("a", GATE_A, {"kind": "gate-a"})
        os.remove(os.path.join(self.d, "b", "scores.json"))
        self.assertNotIn("persona", self.merge())


if __name__ == "__main__":
    unittest.main()
