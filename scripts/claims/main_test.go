package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ledgerFiles splits ledger text, rows and @cover lines, into the files of
// docs/claims/, each named for the page its rows are about.
func ledgerFiles(ledger string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.SplitAfter(ledger, "\n") {
		var page string
		if rest, ok := strings.CutPrefix(l, "@cover "); ok {
			page, _, _ = strings.Cut(strings.TrimSpace(rest), "#")
		} else if f := strings.Split(l, "\t"); len(f) > 1 {
			page = f[1]
		} else {
			continue
		}
		out[ledgerFile(page)] += l
	}
	return out
}

// setLedger replaces the ledger of a tree.
func setLedger(t *testing.T, root, ledger string) {
	t.Helper()
	old, _ := filepath.Glob(filepath.Join(root, ledgerDir, "*.tsv"))
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range ledgerFiles(ledger) {
		write(t, filepath.Join(root, name), text)
	}
	if len(ledgerFiles(ledger)) == 0 { // an empty ledger is still a ledger
		write(t, filepath.Join(root, ledgerDir, "README.tsv"), "# no rows\n")
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// tree writes a small repository: a README, one command page, a bench check,
// a test, and the ledger.
func tree(t *testing.T, readme, page, ledger string) string {
	t.Helper()
	root := t.TempDir()
	put := func(name, text string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("README.md", readme)
	put("docs/commands/run.md", page)
	setLedger(t, root, ledger)
	put("cmd/azhaq/a_test.go", "package main\n\nfunc TestKeepsScope(t *testing.T) {}\n")
	put("bench/scope.go", "package main\n\nfunc f() { addCheck(\"scope: nothing leaves the scope\", true, \"\") }\n")
	return root
}

const page = "# azhaq run\n\n## What it does\n\n1. Never sends a write without its flag.\n2. Prints a map.\n\n## Flags\n\nNever edited by hand.\n"

func problems(t *testing.T, readme, page, ledger string) string {
	t.Helper()
	rep, err := check(tree(t, readme, page, ledger))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(rep.Problems, "\n")
}

func TestAClaimWithAProofPasses(t *testing.T) {
	ledger := "@cover docs/commands/run.md\nrun.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope;bench:scope: nothing leaves\n"
	if got := problems(t, "# azhaq\n", page, ledger); got != "" {
		t.Errorf("problems: %s", got)
	}
}

func TestACoveredPageClaimWithNoProofFails(t *testing.T) {
	got := problems(t, "# azhaq\n", page, "@cover docs/commands/run.md\n")
	if !strings.Contains(got, "run.md:5: a claim with no proof (add it to docs/claims/commands-run.tsv ") || strings.Contains(got, "run.md:9") {
		t.Errorf("want the claim of line 5 and not the Flags section:\n%s", got)
	}
}

func TestAPageNotCoveredIsListedNotFailed(t *testing.T) {
	root := tree(t, "# azhaq\n", page, "")
	if err := os.WriteFile(filepath.Join(root, "docs", "CONCEPTS.md"), []byte("# Concepts\n\n## Scope\n\nNo request goes outside it.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := check(root)
	if err != nil || rep.Backlog["docs/CONCEPTS.md"] != 1 {
		t.Errorf("%v %+v", err, rep)
	}
	// -list prints the sentences of a page that have no claim, covered or not.
	if open := rep.Open["docs/CONCEPTS.md"]; len(open) != 1 || open[0].n != 5 || open[0].section != "Scope" || !strings.Contains(open[0].text, "No request goes outside it") {
		t.Errorf("the sentences with no claim: %+v", open)
	}
	for _, p := range rep.Problems {
		if strings.Contains(p, "CONCEPTS") {
			t.Errorf("a page not covered fails: %s", p)
		}
	}
}

// The README and every command page are covered with no @cover line: a page
// added later cannot begin with a claim that has no proof.
func TestACommandPageIsAlwaysCovered(t *testing.T) {
	root := tree(t, "# azhaq\n\nIt never sends a write.\n", page, "")
	if err := os.WriteFile(filepath.Join(root, "docs", "commands", "new.md"), []byte("# azhaq new\n\n## What it does\n\nIt writes nothing else.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rep.Problems, "\n")
	for _, want := range []string{"README.md:3: a claim with no proof", "run.md:5: a claim with no proof", "new.md:5: a claim with no proof"} {
		if !strings.Contains(got, want) {
			t.Errorf("no problem says %q:\n%s", want, got)
		}
	}
}

func TestARewordedClaimFails(t *testing.T) {
	ledger := "@cover docs/commands/run.md\nrun.no-writes\tdocs/commands/run.md\tNever sends a POST without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	if got := problems(t, "# azhaq\n", page, ledger); !strings.Contains(got, "docs/claims/commands-run.tsv:2: run.no-writes: the text is no longer in docs/commands/run.md") {
		t.Errorf("a claim whose text is gone passes:\n%s", got)
	}
}

func TestAGoneProofFails(t *testing.T) {
	for proof, want := range map[string]string{
		"test:cmd/azhaq:TestRenamed": "TestRenamed is not a test in cmd/azhaq",
		"bench:no such check":        "no bench check says",
		"file:scripts/gone.sh":       "scripts/gone.sh is gone",
		"note:no":                    "says why",
		"guess":                      "want test:DIR:Name",
	} {
		ledger := "run.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\t" + proof + "\n"
		if got := problems(t, "# azhaq\n", page, ledger); !strings.Contains(got, "docs/claims/commands-run.tsv:1: run.no-writes: ") || !strings.Contains(got, want) {
			t.Errorf("proof %q: want %q in:\n%s", proof, want, got)
		}
	}
}

func TestLedgerRowsAreChecked(t *testing.T) {
	ledger := "run.three\tdocs/commands/run.md\tonly three fields\n" + "bad id\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n" +
		"run.a\tdocs/commands/run.md\tshort\ttest:cmd/azhaq:TestKeepsScope\n" +
		"run.a\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n" +
		"readme.b\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n" +
		"run.c\tdocs/commands/gone.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	got := problems(t, "# azhaq\n", page, ledger)
	for _, want := range []string{"want id, file, text and proof", "too short", "in the ledger twice", "the id starts with the page it is about, run.", "is not README.md or a page of docs/ or docs/commands"} {
		if !strings.Contains(got, want) {
			t.Errorf("no problem says %q:\n%s", want, got)
		}
	}
}

// A row of the ledger is in the file of its page, and an id is not in two files.
func TestARowMustBeInTheFileOfItsPage(t *testing.T) {
	row := "run.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	root := tree(t, "# azhaq\n", page, "@cover docs/commands/run.md\n"+row)
	write(t, filepath.Join(root, ledgerDir, "README.tsv"), row+"@cover docs/commands/run.md\n")
	rep, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rep.Problems, "\n")
	for _, want := range []string{
		"docs/claims/README.tsv:1: run.no-writes is a claim about docs/commands/run.md: it belongs in docs/claims/commands-run.tsv",
		"docs/claims/README.tsv:2: @cover docs/commands/run.md belongs in docs/claims/commands-run.tsv",
		"docs/claims/commands-run.tsv:2: run.no-writes is in the ledger twice (also at docs/claims/README.tsv:1)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no problem says %q:\n%s", want, got)
		}
	}
}

// The ledger is the files of docs/claims/ and nothing else: a leftover docs/claims.tsv
// is named, and no ledger at all is an error.
func TestTheOldSingleFileIsNamed(t *testing.T) {
	root := tree(t, "# azhaq\n", page, "")
	write(t, filepath.Join(root, "docs", "claims.tsv"), "")
	rep, err := check(root)
	if err != nil || !strings.Contains(strings.Join(rep.Problems, "\n"), "docs/claims.tsv: the ledger is one file per page now") {
		t.Errorf("%v %+v", err, rep)
	}
	if err := os.RemoveAll(filepath.Join(root, ledgerDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := check(root); err == nil {
		t.Error("a repository with no ledger passes")
	}
}

func TestLedgerFileNames(t *testing.T) {
	for page, want := range map[string]string{
		"README.md":              "docs/claims/README.tsv",
		"docs/CONCEPTS.md":       "docs/claims/CONCEPTS.tsv",
		"docs/commands/run.md":   "docs/claims/commands-run.tsv",
		"docs/commands/ports.md": "docs/claims/commands-ports.tsv",
	} {
		if got := ledgerFile(page); got != want {
			t.Errorf("%s: %s, want %s", page, got, want)
		}
	}
}

// A change to the claims of one page touches that page's file alone: the
// other files stay byte for byte as they are, so two pull requests about
// different pages cannot conflict in the ledger.
func TestAPageEditChangesOnlyItsOwnLedgerFile(t *testing.T) {
	ports := "# azhaq ports\n\n## What it does\n\nIt never scans a port outside the scope.\n"
	rowRun := "run.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	rowPorts := "ports.scope\tdocs/commands/ports.md\tnever scans a port outside the scope\ttest:cmd/azhaq:TestKeepsScope\n"
	root := tree(t, "# azhaq\n", page, "@cover docs/commands/run.md\n"+rowRun)
	write(t, filepath.Join(root, "docs", "commands", "ports.md"), "# azhaq ports\n")
	snapshot := func() map[string]string {
		out := map[string]string{}
		files, _ := filepath.Glob(filepath.Join(root, ledgerDir, "*"))
		for _, f := range files {
			raw, _ := os.ReadFile(f)
			out[filepath.Base(f)] = string(raw)
		}
		return out
	}
	before := snapshot()
	// The page gains a claim; its row goes in the page's file and nowhere else.
	write(t, filepath.Join(root, "docs", "commands", "ports.md"), ports)
	if rep, _ := check(root); !strings.Contains(strings.Join(rep.Problems, "\n"), "ports.md:5: a claim with no proof (add it to docs/claims/commands-ports.tsv ") {
		t.Fatalf("the claim of the edited page has no proof: %v", rep.Problems)
	}
	write(t, filepath.Join(root, ledgerFile("docs/commands/ports.md")), rowPorts)
	if rep, _ := check(root); len(rep.Problems) != 0 {
		t.Fatalf("%v", rep.Problems)
	}
	after := snapshot()
	for name, text := range after {
		if was, ok := before[name]; ok && was != text {
			t.Errorf("%s changed with a page it is not about", name)
		}
	}
	if len(after) != len(before)+1 || after["commands-ports.tsv"] != rowPorts {
		t.Errorf("want one new file, commands-ports.tsv: %v", after)
	}
}

// A claim proves the sentences its text touches, not the ones beside it.
func TestASentenceBesideAProvedOneNeedsItsOwnProof(t *testing.T) {
	pg := "# azhaq run\n\n## What it does\n\nIt never sends a write without its flag. It always asks the scope first.\n"
	ledger := "@cover docs/commands/run.md\nrun.no-writes\tdocs/commands/run.md\tnever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	got := problems(t, "# azhaq\n", pg, ledger)
	if !strings.Contains(got, "run.md:5: a claim with no proof") || !strings.Contains(got, "It always asks the scope first") || strings.Contains(got, "never sends a write") {
		t.Errorf("want the second sentence alone:\n%s", got)
	}
	ledger += "run.scope\tdocs/commands/run.md\tIt always asks the scope first\ttest:cmd/azhaq:TestKeepsScope\n"
	if got := problems(t, "# azhaq\n", pg, ledger); got != "" {
		t.Errorf("both sentences have a proof:\n%s", got)
	}
}

// @cover FILE#Section holds that section of a page, and not the rest of it.
func TestASectionCoverHoldsOnlyThatSection(t *testing.T) {
	pg := "# Concepts\n\n## Scope\n\nNo request goes outside it.\n\n## Other\n\nNever guess.\n"
	root := tree(t, "# azhaq\n", page, "@cover docs/CONCEPTS.md#Scope\n")
	if err := os.WriteFile(filepath.Join(root, "docs", "CONCEPTS.md"), []byte(pg), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rep.Problems, "\n")
	if !strings.Contains(got, "CONCEPTS.md:5: a claim with no proof") || strings.Contains(got, "CONCEPTS.md:9") {
		t.Errorf("want the Scope claim and not the Other one:\n%s", got)
	}
	if rep.Backlog["docs/CONCEPTS.md"] != 1 {
		t.Errorf("the line outside the section is backlog: %+v", rep.Backlog)
	}
	setLedger(t, root, "@cover docs/CONCEPTS.md#Nowhere\n")
	rep, _ = check(root)
	if got := strings.Join(rep.Problems, "\n"); !strings.Contains(got, "no such") {
		t.Errorf("a section that does not exist passes:\n%s", got)
	}
}

// The pages of docs/ are claim pages, and their ids start with docs-.
func TestAPageOfDocsTakesClaims(t *testing.T) {
	pg := "# Concepts\n\n## Scope\n\nNo request goes outside it.\n"
	run := "run.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestKeepsScope\n"
	root := tree(t, "# azhaq\n", page, run+"concepts.scope\tdocs/CONCEPTS.md\tNo request goes outside it\ttest:cmd/azhaq:TestKeepsScope\n")
	if err := os.WriteFile(filepath.Join(root, "docs", "CONCEPTS.md"), []byte(pg), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, _ := check(root)
	if got := strings.Join(rep.Problems, "\n"); !strings.Contains(got, "the id starts with the page it is about, docs-concepts.") {
		t.Errorf("a docs page id with the wrong prefix passes:\n%s", got)
	}
	setLedger(t, root, run+"docs-concepts.scope\tdocs/CONCEPTS.md\tNo request goes outside it\ttest:cmd/azhaq:TestKeepsScope\n")
	if rep, _ = check(root); len(rep.Problems) != 0 {
		t.Errorf("%v", rep.Problems)
	}
}

// The repository's own README and command pages: every claim of a covered
// page has a proof, and every proof is still there.
func TestRepositoryClaimsHaveProof(t *testing.T) {
	if raceOn {
		// The checks job runs go run ./scripts/claims on every push; under
		// -race this walk of the repository takes about 9 of the 10 minutes.
		t.Skip("the checks job runs the same check without -race")
	}
	rep, err := check("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Problems {
		t.Error(p)
	}
	if rep.Claims == 0 {
		t.Error("the ledger is empty")
	}
}

// A test that skips every time proves nothing; one that skips only where a
// tool is missing is still a proof where it runs.
func TestAProofThatAlwaysSkipsFails(t *testing.T) {
	ledger := "run.no-writes\tdocs/commands/run.md\tNever sends a write without its flag\ttest:cmd/azhaq:TestSkipped\n"
	root := tree(t, "# azhaq\n", "# azhaq run\n\n## What it does\n\nNever sends a write without its flag.\n", ledger)
	body := "package main\n\nfunc TestSkipped(t *testing.T) {\n\tt.Skip(\"later\")\n}\n\nfunc TestSometimes(t *testing.T) {\n\tif noChrome {\n\t\tt.Skip(\"no chrome\")\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(root, "cmd", "azhaq", "b_test.go"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rep.Problems, "\n"); !strings.Contains(got, "TestSkipped always skips") {
		t.Errorf("a test that always skips proves a claim:\n%s", got)
	}
	ledger = strings.Replace(ledger, "TestSkipped", "TestSometimes", 1)
	setLedger(t, root, ledger)
	rep, _ = check(root)
	if got := strings.Join(rep.Problems, "\n"); strings.Contains(got, "skips") {
		t.Errorf("a test that skips only without Chrome is no proof:\n%s", got)
	}
}
