//go:build !unix

package safefile

import "os"

// hardlinkCount: no portable link count off unix; the
// caller then relies on the regular-file check alone.
func hardlinkCount(info os.FileInfo) (uint64, bool) {
	return 0, false
}

// sameEntryState off unix: size and mtime only.
func sameEntryState(before, after os.FileInfo) bool {
	return before.Size() == after.Size() &&
		before.ModTime().Equal(after.ModTime())
}
