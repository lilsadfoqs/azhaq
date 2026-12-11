package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// alsoBin is azhaq built from another git ref, timed beside this build in
// the same turns (-also-ref): two builds compared on one machine, where two
// records may come from machines that differ by half.
type alsoBin struct {
	Ref  string
	Path string
}

var alsoBins []alsoBin

var unsafeRef = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// refName is a ref as a file name.
func refName(ref string) string { return unsafeRef.ReplaceAllString(ref, "_") }

// buildAlso builds azhaq at each ref, from a copy of the ref's tree.
func buildAlso(refs string) error {
	for _, ref := range strings.Split(refs, ",") {
		if ref = strings.TrimSpace(ref); ref == "" {
			continue
		}
		src := filepath.Join(work, "also", refName(ref))
		if err := os.RemoveAll(src); err != nil {
			return err
		}
		if err := os.MkdirAll(src, 0o755); err != nil {
			return err
		}
		tree := exec.Command("sh", "-c", `git archive --format=tar "$1" | tar -x -C "$2"`, "sh", ref, src)
		if out, err := tree.CombinedOutput(); err != nil {
			return fmt.Errorf("git archive %s: %v: %s", ref, err, out)
		}
		bin := filepath.Join(binDir, "azhaq-"+refName(ref))
		build := exec.Command("go", "build", "-o", bin, "./cmd/azhaq")
		build.Dir = src
		if out, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("go build at %s: %v: %s", ref, err, out)
		}
		if err := freshCopy(bin); err != nil {
			return err
		}
		alsoBins = append(alsoBins, alsoBin{ref, bin})
		logf("built azhaq at %s", ref)
	}
	return nil
}
