package ledger

import (
	"os"

	"golang.org/x/sys/windows"
)

const hasLock = true

// lockFile waits for an exclusive lock on one byte far past the end of the
// file, so a reader of the file's lines (azhaq ledger -verify) is never blocked.
func lockFile(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: 0x7fffffff}
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol)
}

func unlockFile(f *os.File) {
	ol := &windows.Overlapped{OffsetHigh: 0x7fffffff}
	windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
