//go:build unix

package safefile

import (
	"os"
	"syscall"
)

// hardlinkCount reports the inode's link count, when
// the platform exposes it.
func hardlinkCount(info os.FileInfo) (uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}

// sameEntryState reports whether two stats of one open
// entry show no mutation between them: same inode,
// link count, mode, size and mtime, plus ctime where
// the platform exposes it in a portable field (linux).
// Ctime is the part an editor cannot put back —
// utimens restores mtime but bumps ctime — so a
// same-size edit during a read, or a hardlink created
// during it, still shows.
func sameEntryState(before, after os.FileInfo) bool {
	if before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return false
	}
	b, bok := before.Sys().(*syscall.Stat_t)
	a, aok := after.Sys().(*syscall.Stat_t)
	if !bok || !aok {
		return true
	}
	if b.Dev != a.Dev || b.Ino != a.Ino ||
		b.Nlink != a.Nlink || b.Mode != a.Mode {
		return false
	}
	bc, bok := ctimeOf(before)
	ac, aok := ctimeOf(after)
	return !bok || !aok || bc == ac
}
