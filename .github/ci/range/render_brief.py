#!/usr/bin/env python3
"""render_brief.py KIND VERSION VARS.json TRIAL_DIR [build|release] [--persona allinone]: prints the brief for KIND
with its placeholders filled: the release under test (already installed in
./bin, except gate's part B which installs nothing), each client's domain,
address range and resolver (from build.py's vars.json), and what each phase
may use. Exits 1 when a placeholder is left over.

KIND is research or hunter (two phases, RESEARCH.md/HUNTER.md, kept for
older trials), or one of the gate's kinds (GATE.md, one estate from
.github/ci/range/pool.json):
  gate-a    part A, the engagement, with azhaq as the main tool
  gate-b    part B, the head-to-head on the local labs
  baseline  the same engagement as gate-a, usual tools only, azhaq off
  control-a the control (below) for part A: the same brief, with orvel as the candidate
  control-b the control for part B

--persona allinone (gate-a, gate-b, baseline; not the control, whose candidate is
a front end over the single tools) renders the
brief for a reviewer who relies on an all-in-one tool (BBOT): the parenthesis
that names the reviewer's stack in GATE.md's opening line is the only change.
"""
import json
import os
import re
import sys

USUAL = "your usual tools only."
# azhaq is in ./bin before the review starts (trial.yml), so installing it is not part of the timed work.
HAVE = ("azhaq __VERSION__ is installed at ./bin/azhaq (by the release's install script, with the checksum and "
        "signature checked; you may verify it again).")
AZHAQ = (HAVE + " Use it as your main tool. "
         "Use other tools only where it cannot do the job, and log each such fallback with the reason in ./notes/fallbacks.md.")

PHASES = {
    # kind: (template, phase 1 tools, phase 2 tools)
    "research": ("RESEARCH.md",
                 USUAL + " " + HAVE + " Do not run it in phase 1.",
                 AZHAQ),
    "hunter": ("HUNTER.md",
               AZHAQ,
               USUAL + " azhaq must not be used in this session."),
}

GATE_FILE = "GATE.md"

# The reviewer's persona: "stack" (GATE.md as it is: single tools) or "allinone", whose only difference is the
# parenthesis after "rely on a stack you trust" in GATE.md's opening line (the tools the reviewer relies on).
# The brief's scoring rules, items and anchors are the same for both; only what the reviewer compares with changes.
PERSONAS = ("stack", "allinone")
ALLINONE_STACK = ("(BBOT with its subdomain-enum, spider and web presets, nuclei, curl and your own scripts; "
                  "you reach for single tools such as ffuf or nmap only when BBOT falls short)")
_STACK_SENTENCE = re.compile(r"(?<=rely on a stack you trust )\([^()\n]*\)")
GATE_AZHAQ_TOOLS = ("azhaq __VERSION__ is at ./bin/azhaq, __AZHAQ_ORIGIN__. Use it as your main tool. "
                    "Use other tools only where it cannot do the job, and log each such fallback with the reason in "
                    "./notes/fallbacks.md.")
GATE_USUAL_TOOLS = USUAL + " azhaq is not installed here and must not be used."


def render(kind, version, variables, trial_dir):
    if kind not in PHASES:
        raise ValueError("kind must be research or hunter, not %r" % kind)
    name, p1, p2 = PHASES[kind]
    with open(os.path.join(trial_dir, name), encoding="utf-8") as f:
        text = f.read()
    values = dict(variables)
    values.update({"VERSION": version, "PHASE1_TOOLS": p1.replace("__VERSION__", version),
                   "PHASE2_TOOLS": p2.replace("__VERSION__", version)})
    for k, v in values.items():
        text = text.replace("__%s__" % k, v)
    left = sorted(set(re.findall(r"__[A-Z0-9_]+__", text)))
    if left:
        raise ValueError("placeholders left in %s: %s" % (name, ", ".join(left)))
    return text


_GATE_MARKER = re.compile(r"^<!-- GATE:(PART-A|PART-B) -->[ \t]*\n", re.M)


def gate_part(text, part):
    """The shared preamble (before the first marker) plus PART ("a" or "b")
    of GATE.md; the other part's block is dropped."""
    pieces = _GATE_MARKER.split(text)
    shared = pieces[0]
    blocks = dict(zip(pieces[1::2], pieces[2::2]))
    want = "PART-A" if part == "a" else "PART-B"
    if want not in blocks:
        raise ValueError("GATE.md has no %s section" % want)
    return shared + blocks[want]


# The control: the gate's review with a different candidate, to measure what
# the scale can give. The candidate, orvel, is a front end over the very tools
# the reviewer already uses (.github/ci/control/README.md). The brief is
# GATE.md with only these changes, nothing else:
#   1. the candidate's name: every "azhaq" becomes "orvel" (the path
#      ./bin/orvel, "orvel's README", ...);
#   2. the first paragraph's claim (the repository address, "adds
#      capabilities none of those tools have", "safe to drive through an AI
#      assistant") becomes "claims it can replace that stack: it is one front
#      end over those same tools";
#   3. where the candidate is: the line GATE_AZHAQ_TOOLS (part A) and part
#      B's first line say it is in ./bin beside the tools it runs, instead of
#      how azhaq was built or installed, and part B drops the note about a
#      separate job checking an install script (orvel has none);
#   4. part B's safety-claim cap is dropped: orvel makes no safety claim;
#   5. the sentences saying the usual single tools are in ./bin and that orvel run chains them (both
#      parts) become: the tools orvel runs are in ./bin beside it.
# Where the brief must differ further, the variant that can only help the
# control score higher is the one used. Every other line is kept as it is:
# the items, the anchors, the coverage rules, the scorecard format, the
# persona. Checklist lines that name features only azhaq has stay too: the
# reviewer marks them untested or failed, and those areas are not what the
# control measures. test_control.py renders both and diffs them against gate.
CONTROL_NAME = ("azhaq", "orvel")
# The sentences GATE.md has, after "nmap is installed already", about the stack in ./bin; in the control the
# stack is orvel's own tools, so it only says where they are.
GATE_STACK = ("The usual single recon tools are also installed in ./bin, at pinned versions (./bin/orvel-stack.tsv lists them). "
              "`./bin/orvel run` chains them as experienced users do, for a timed run of the usual way on the same target. "
              "You may use them, reinstall them or ignore them, and install anything else you rely on.")
CONTROL_STACK = ("The tools orvel runs are installed in ./bin beside it, at pinned versions (./bin/orvel-stack.tsv lists them). "
                 "You may use them, reinstall them or ignore them, and install anything else you rely on.")
# (parts it applies to, GATE.md's text, the control's text); each must be in
# its parts exactly once.
CONTROL_EDITS = [
    ("ab", "A new open-source tool, azhaq (https://github.com/lilsadfoqs/azhaq, latest build __VERSION__), claims it can "
           "replace that stack, adds capabilities none of those tools have, and is safe to drive through an AI assistant.",
     "A new tool, orvel (build __VERSION__), claims it can replace that stack: it is one front end over those same tools."),
    ("ab", GATE_STACK, CONTROL_STACK),
    ("b", " Installing it is not part of this review: a separate CI job checks the install script against a snapshot build.",
     " Installing it is not part of this review."),
    ("b", "; the install script is checked by CI on its own.", "."),
]
# Whole lines dropped from part B (matched by their start).
CONTROL_DROP = ["- **A safety claim that proves false** caps that area at 5"]


def control_text(part, text):
    """TEXT, PART "a" or "b" of GATE.md, with the control's changes. A change
    that does not apply raises, so a reworded GATE.md is noticed here."""
    for parts, old, new in CONTROL_EDITS:
        if part not in parts:
            continue
        if text.count(old) != 1:
            raise ValueError("GATE.md part %s no longer has, once, the text the control changes: %r" % (part, old[:50]))
        text = text.replace(old, new)
    lines = text.split("\n")
    for start in CONTROL_DROP if part == "b" else []:
        hits = [i for i, line in enumerate(lines) if line.startswith(start)]
        if len(hits) != 1:
            raise ValueError("GATE.md part b no longer has, once, the line the control drops: %r" % start)
        del lines[hits[0]]
    return "\n".join(lines).replace(*CONTROL_NAME)


# Where ./bin/azhaq came from: a CI build of the commit, or the release; the
# control's candidate is installed by its own script with the tools it runs.
ORIGINS = {"build": "built from the commit under review",
           "release": "installed by the release's install script, with the checksum and signature checked",
           "control": "with the tools it runs installed beside it in ./bin (./bin/orvel-README.md lists them)"}


def persona_text(text, persona):
    """TEXT (GATE.md) for PERSONA: "stack" is TEXT itself; "allinone" has the stack's parenthesis replaced. A GATE.md
    without exactly one such parenthesis raises, so a reworded opening line is noticed here."""
    if persona not in PERSONAS:
        raise ValueError("persona must be one of %s, not %r" % (", ".join(PERSONAS), persona))
    if persona == "stack":
        return text
    if len(_STACK_SENTENCE.findall(text)) != 1:
        raise ValueError("GATE.md no longer has, once, the stack's parenthesis the all-in-one persona replaces")
    return _STACK_SENTENCE.sub(lambda _: ALLINONE_STACK, text)


def render_gate(part, version, variables, trial_dir, tools, origin="build", control=False, persona="stack"):
    """PART "a" or "b" of GATE.md, TOOLS "azhaq" or "usual" for part a's
    engagement (part b always has azhaq already installed). CONTROL renders
    the control's brief (above): the candidate is orvel. PERSONA is "stack"
    (the default) or "allinone" (persona_text); the control has only "stack",
    because its candidate, orvel, is a front end over the single tools."""
    if control and persona != "stack":
        raise ValueError("the control's reviewer keeps the single tools orvel fronts: no persona %r" % persona)
    with open(os.path.join(trial_dir, GATE_FILE), encoding="utf-8") as f:
        text = gate_part(persona_text(f.read(), persona), part)
    if control:
        text, origin = control_text(part, text), "control"
    values = dict(variables)
    values["VERSION"] = version
    values["AZHAQ_ORIGIN"] = ORIGINS[origin]
    if part == "a":
        tool_text = GATE_AZHAQ_TOOLS if tools == "azhaq" else GATE_USUAL_TOOLS
        if control:
            tool_text = tool_text.replace(*CONTROL_NAME)
        values["ENGAGEMENT_TOOLS"] = tool_text.replace("__VERSION__", version).replace("__AZHAQ_ORIGIN__", ORIGINS[origin])
    for k, v in values.items():
        text = text.replace("__%s__" % k, v)
    left = sorted(set(re.findall(r"__[A-Z0-9_]+__", text)))
    if left:
        raise ValueError("placeholders left in GATE.md (part %s): %s" % (part, ", ".join(left)))
    return text


def main(argv):
    argv, persona = list(argv), "stack"
    for i, a in enumerate(argv):
        if a == "--persona" or a.startswith("--persona="):
            if a == "--persona":
                if i + 1 >= len(argv):
                    print(__doc__, file=sys.stderr)
                    return 2
                persona = argv[i + 1]
                del argv[i:i + 2]
            else:
                persona = a.split("=", 1)[1]
                del argv[i]
            break
    if len(argv) not in (5, 6) or (len(argv) == 6 and argv[5] not in ORIGINS):
        print(__doc__, file=sys.stderr)
        return 2
    kind, version, trial_dir = argv[1], argv[2], argv[4]
    if persona != "stack" and kind not in ("gate-a", "gate-b", "baseline"):
        print("render_brief.py: --persona is for the gate and baseline kinds, not %s" % kind, file=sys.stderr)
        return 2
    origin = argv[5] if len(argv) == 6 else "build"
    with open(argv[3], encoding="utf-8") as f:
        variables = json.load(f)
    try:
        if kind == "gate-a":
            text = render_gate("a", version, variables, trial_dir, "azhaq", origin, persona=persona)
        elif kind == "gate-b":
            text = render_gate("b", version, variables, trial_dir, "azhaq", origin, persona=persona)
        elif kind == "baseline":
            text = render_gate("a", version, variables, trial_dir, "usual", persona=persona)
        elif kind in ("control-a", "control-b"):
            text = render_gate(kind[-1], version, variables, trial_dir, "azhaq", control=True, persona=persona)
        else:
            text = render(kind, version, variables, trial_dir)
        sys.stdout.write(text)
    except ValueError as e:
        print("render_brief.py: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
