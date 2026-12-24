//go:build unix && !linux

package safefile

import (
	"os"
	"syscall"
)

// ctimeOf: the Stat_t field spelling differs off linux
// (Ctimespec); sameEntryState then relies on inode,
// link count, mode, size and mtime.
func ctimeOf(info os.FileInfo) (syscall.Timespec, bool) {
	return syscall.Timespec{}, false
}
