//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package ledger

import "os"

// hasLock is false here: no lock keeps a second writer out, so a writer that
// finds the file longer than it left it stops and says so.
const hasLock = false

func lockFile(*os.File) error { return nil }
func unlockFile(*os.File)     {}
