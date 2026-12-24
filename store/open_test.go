package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/types"
)

func pragma(t *testing.T, s *Store, name string) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow(`PRAGMA ` + name).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A workspace that is deleted when its command ends has nothing to make
// durable: no fsync. One a user keeps stays at NORMAL.
func TestScratchWorkspaceIsNotMadeDurable(t *testing.T) {
	dir := t.TempDir()
	kept, err := Open(filepath.Join(dir, "kept.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	scratch, err := OpenScratch(filepath.Join(dir, "scratch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()
	if got := pragma(t, kept, "synchronous"); got != 1 || kept.Scratch() {
		t.Errorf("a kept workspace: synchronous %d (want 1, NORMAL), scratch %v", got, kept.Scratch())
	}
	if got := pragma(t, scratch, "synchronous"); got != 0 || !scratch.Scratch() {
		t.Errorf("a scratch workspace: synchronous %d (want 0, OFF), scratch %v", got, scratch.Scratch())
	}
	// It is still a whole workspace: a run can be written to it and read back.
	if err := scratch.BeginRun("r1", 1, 1); err != nil {
		t.Fatal(err)
	}
	if runs, err := scratch.Runs(); err != nil || len(runs) != 1 {
		t.Errorf("runs of a scratch workspace: %v, %v", runs, err)
	}
	again, err := OpenExistingScratch(filepath.Join(dir, "scratch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.Scratch() {
		t.Error("OpenExistingScratch did not open a scratch workspace")
	}
}

// The schema is made once: a workspace is stamped when it is whole, and the
// next open runs none of the statements that make it.
func TestAWholeWorkspaceIsNotMigratedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pragma(t, s, "user_version"); got != schemaVersion {
		t.Fatalf("a new workspace is stamped %d, want %d", got, schemaVersion)
	}
	if _, err := s.db.Exec(`DROP TABLE spend`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'spend'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a stamped workspace was migrated again: spend table found %d times (%v)", n, err)
	}
}

// A workspace made before the stamp, with the older columns missing, is
// brought up to date and stamped on its first open.
func TestAnOlderWorkspaceIsMigratedAndStamped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, started INTEGER NOT NULL, capped INTEGER NOT NULL DEFAULT 0, depth INTEGER NOT NULL DEFAULT 0, max_items INTEGER NOT NULL DEFAULT 0);
CREATE TABLE observations (id TEXT PRIMARY KEY, entity_id TEXT NOT NULL, collector TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, confidence REAL NOT NULL, observed_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := pragma(t, s, "user_version"); got != schemaVersion {
		t.Errorf("an older workspace is stamped %d after its first open, want %d", got, schemaVersion)
	}
	for _, col := range []struct{ table, name string }{{"observations", "run_id"}, {"runs", "args"}, {"runs", "requests"}} {
		var n int
		q := `SELECT COUNT(*) FROM pragma_table_info('` + col.table + `') WHERE name = '` + col.name + `'`
		if err := s.db.QueryRow(q).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s.%s after the first open: %d (%v)", col.table, col.name, n, err)
		}
	}
}

func errorsPlan(t *testing.T, s *Store) string {
	t.Helper()
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT payload FROM observations WHERE entity_id = ? AND run_id = ? AND collector = ? AND kind = 'error'`, "e", "r", "c")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	return plan
}

// A workspace without the index a task's start reads its earlier errors by
// (one an older azhaq wrote) is given it on its next open, and the read is
// planned on it.
func TestDroppingErrorsUsesAnIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errorsPlan(t, s), "observations_errors") {
		t.Errorf("a new workspace reads the errors of an entity by scanning the table: %s", errorsPlan(t, s))
	}
	if _, err := s.db.Exec(`DROP INDEX observations_errors`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !strings.Contains(errorsPlan(t, s), "observations_errors") {
		t.Errorf("an older workspace was not given the index: %s", errorsPlan(t, s))
	}
}

// The index only speeds a read up: a workspace that cannot be written opens
// without it, and what it holds can be read.
func TestAReadOnlyWorkspaceOpensWithoutTheIndex(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only file")
	}
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginRun("r1", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertEntity(types.TypeURL, "http://127.0.0.1/", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX observations_errors; PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenExisting(path)
	if err != nil {
		t.Fatalf("a read-only workspace does not open: %v", err)
	}
	defer ro.Close()
	if ents, err := ro.Entities(); err != nil || len(ents) != 1 {
		t.Errorf("entities of a read-only workspace: %v, %v", ents, err)
	}
	if strings.Contains(errorsPlan(t, ro), "observations_errors") {
		t.Error("the index was made in a file that cannot be written")
	}
}

// A workspace another process is writing to is opened at once, without
// waiting out the busy timeout for an index it does not need.
func TestABusyWorkspaceOpensWithoutWaiting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX observations_errors`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	holder, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	tx, err := holder.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO meta (k, v) VALUES ('x', 'y')`); err != nil { // the write lock
		t.Fatal(err)
	}
	t0 := time.Now()
	busy, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if d := time.Since(t0); d > 2*time.Second {
		t.Errorf("opening a workspace under a write lock took %v", d)
	}
}

// Processes may open one new path together: each gets a whole workspace.
func TestANewWorkspaceOpenedByManyAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	errs := make(chan error, 4)
	for i := range cap(errs) {
		go func() {
			s, err := Open(path)
			if err == nil {
				err = s.BeginRun(string(rune('a'+i)), 1, 1)
				_ = s.Close()
			}
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// A workspace of an earlier version that cannot be written still opens.
func TestAnUnstampedReadOnlyWorkspaceOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginRun("r1", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	s, err = OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if runs, err := s.Runs(); err != nil || len(runs) != 1 {
		t.Errorf("runs %v, %v", runs, err)
	}
}
