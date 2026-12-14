package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// runCPU is what mapping one app with `azhaq run` costs against katana's
// deepest crawl of it (-jc -jsl, depth 3): the CPU seconds of the process, the
// median of runs taken in turn so that a machine that gets busier costs both
// the same. The app is a single-page one whose scripts are megabytes, where
// reading them is most of the work.
type runCPU struct {
	Target     string  `json:"target"`
	Runs       int     `json:"runs"`
	AzhaqCPU   float64 `json:"azhaq_cpu_seconds"`
	KatanaCPU  float64 `json:"katana_cpu_seconds"`
	AzhaqWall  float64 `json:"azhaq_seconds"`
	KatanaWall float64 `json:"katana_seconds"`
	// Also is azhaq built at other refs (-also-ref, -before), run in the same turns.
	Also []alsoCPU `json:"also,omitempty"`
	// Before is the ref among Also that is the release before (-before).
	Before string `json:"before,omitempty"`
	// Requests and Stages are the last run's ledger: what it sent the app, and each collector's share.
	Requests int        `json:"azhaq_requests,omitempty"`
	Stages   []runStage `json:"stages,omitempty"`
	// Replay is the app, started anew each time, answering that run's GETs again with no tool between.
	Replay []appReplay `json:"replay,omitempty"`
	Parts  []runPart   `json:"parts,omitempty"` // the same map with a group of checks off
}

type alsoCPU struct {
	Ref  string  `json:"ref"`
	CPU  float64 `json:"cpu_seconds"`
	Wall float64 `json:"seconds"`
}

// benchRunCPU takes the row on app: azhaq run against katana -jc -jsl.
func benchRunCPU(app string) *runCPU {
	row := &runCPU{Target: app, Runs: cpuRuns}
	const name = "juice-shop run: CPU ≤ katana -jc -jsl's"
	dir, err := os.MkdirTemp(work, "runcpu")
	if err != nil {
		addCheck(name, false, "%v", err)
		return row
	}
	defer os.RemoveAll(dir) //nolint:errcheck // Best-effort cleanup of temporary data.
	azArgs := append([]string{"run", "-url", app, "-db", filepath.Join(dir, "cpu.db"), "-quiet"}, azPace(app)...)
	kaArgs := append([]string{"-u", app, "-d", "3", "-jc", "-jsl", "-silent", "-nc", "-timeout", "10", "-c", "10"}, katanaPace(app)...)
	var azCPU, kaCPU, azWall, kaWall []float64
	alsoCPUs, alsoWalls := make([][]float64, len(alsoBins)), make([][]float64, len(alsoBins))
	for i := 0; i < cpuRuns; i++ {
		for _, f := range []string{"cpu.db", "cpu.db.ledger.jsonl", "cpu.db.stop"} {
			_ = os.Remove(filepath.Join(dir, f))
		}
		freshApp(app)
		_, c, w, err := cpuCmd(dir, azhaq, azArgs...)
		if err != nil {
			addCheck(name, false, "azhaq failed: %v", err)
			return row
		}
		azCPU, azWall = append(azCPU, c), append(azWall, w)
		for j, b := range alsoBins {
			db := filepath.Join(dir, "cpu-"+refName(b.Ref)+".db")
			for _, f := range []string{db, db + ".ledger.jsonl", db + ".stop"} {
				_ = os.Remove(f)
			}
			freshApp(app)
			args := append([]string{"run", "-url", app, "-db", db, "-quiet"}, azPace(app)...)
			if _, c, w, err := cpuCmd(dir, b.Path, args...); err == nil {
				alsoCPUs[j], alsoWalls[j] = append(alsoCPUs[j], c), append(alsoWalls[j], w)
			} else {
				logf("azhaq at %s failed: %v", b.Ref, err)
			}
		}
		freshApp(app)
		_, c, w, err = cpuCmd(dir, ref("katana"), kaArgs...)
		if err != nil {
			addCheck(name, false, "katana failed: %v", err)
			return row
		}
		kaCPU, kaWall = append(kaCPU, c), append(kaWall, w)
	}
	row.AzhaqCPU, row.KatanaCPU = median(azCPU), median(kaCPU)
	row.AzhaqWall, row.KatanaWall = median(azWall), median(kaWall)
	es := readLedger(filepath.Join(dir, "cpu.db.ledger.jsonl"))
	row.Requests, row.Stages = len(es), runStages(es)
	if urls := replayGETs(es); len(urls) > 0 {
		for _, n := range replayFlights {
			freshApp(app)
			row.Replay = append(row.Replay, replayApp(urls, n))
		}
	}
	row.Parts = runParts(app, dir)
	also := ""
	for j, b := range alsoBins {
		a := alsoCPU{Ref: b.Ref}
		if len(alsoWalls[j]) > 0 {
			a.CPU, a.Wall = median(alsoCPUs[j]), median(alsoWalls[j])
		}
		row.Also = append(row.Also, a)
		also += fmt.Sprintf("; in the same turns, azhaq at %s %.2f CPU s in %.1f s (%d runs)", b.Ref, a.CPU, a.Wall, len(alsoWalls[j]))
	}
	for _, a := range row.Also {
		if a.Ref != beforeRef {
			continue
		}
		row.Before = a.Ref
		const timed = "juice-shop run: time ≤ 1.05× the release before's on this machine"
		if a.Wall == 0 {
			addCheck(timed, false, "azhaq at %s gave no run to compare with | %s", a.Ref, cmdLine(azhaq, azArgs...))
			break
		}
		addCheck(timed, !slowerThanBefore(row.AzhaqWall, a.Wall), "azhaq %.1f s, azhaq at %s %.1f s (%.2f×, the median of %d runs in turn) | %s",
			row.AzhaqWall, a.Ref, a.Wall, row.AzhaqWall/a.Wall, cpuRuns, cmdLine(azhaq, azArgs...))
		break
	}
	addCheck(name, row.AzhaqCPU <= row.KatanaCPU,
		"azhaq %.2f CPU s in %.1f s, katana %.2f CPU s in %.1f s (%.2f×, the median of %d runs in turn)%s | %s vs %s",
		row.AzhaqCPU, row.AzhaqWall, row.KatanaCPU, row.KatanaWall, cpuRatio(row.AzhaqCPU, row.KatanaCPU), cpuRuns, also,
		cmdLine(azhaq, azArgs...), cmdLine("katana", kaArgs...))
	return row
}
