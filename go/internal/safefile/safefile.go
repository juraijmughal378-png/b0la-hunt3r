// Package safefile opens pack files without following
// symlinks and without blocking on special files
// (wave 2D, 2026-12-22).
//
// The check-then-open pattern used across the evidence
// packages — Lstat, refuse symlinks/non-regular files,
// then open and SameFile-check — has two holes a plain
// os.Open leaves open if the entry is swapped between
// the check and the open: a symlink swap is followed
// before the SameFile check can refuse it, and a FIFO
// swap blocks the open forever, so the check never runs
// at all. Opening with O_NOFOLLOW|O_NONBLOCK (unix)
// closes both: a symlink fails with ELOOP and a FIFO
// opens immediately so the caller's regular-file /
// SameFile check refuses it. O_NONBLOCK is harmless on
// regular files. On non-unix platforms the helpers fall
// back to plain opens and the callers' checks still
// apply; the swap race is a unix-filesystem concern in
// practice for this tool.
package safefile

import (
	"fmt"
	"os"
)

// OpenRead opens path read-only, refusing to follow a
// final-component symlink, refusing a hardlinked
// regular file (the alias O_NOFOLLOW cannot see: its
// bytes belong to an inode another directory names),
// and never blocking on a FIFO or device. The caller
// must still Stat the result and refuse non-regular
// files: OpenRead only guarantees the open itself
// neither follows nor hangs.
func OpenRead(path string) (*os.File, error) {
	f, err := openRead(path)
	if err != nil {
		return nil, err
	}
	if info, serr := f.Stat(); serr == nil &&
		info.Mode().IsRegular() {
		if nlink, known := hardlinkCount(info); known && nlink > 1 {
			f.Close()
			return nil, ErrHardlinked
		}
	}
	return f, nil
}

// OpenWrite opens path for writing, creating or
// truncating it, refusing to follow a final-component
// symlink, so a link planted (or swapped in) at the
// path cannot redirect the write outside the chosen
// directory. A FIFO or device at path is refused after
// the non-blocking open (lane H 2026-12-23), so the
// write cannot land in a pipe whose reader is waiting.
// Truncation waits for the regular-file and hardlink
// checks (lane D 2026-12-23): O_TRUNC at open destroyed
// a hardlinked outside file before any check could
// refuse the shared inode.
func OpenWrite(path string, perm os.FileMode) (*os.File, error) {
	f, err := openWrite(path, perm.Perm())
	if err != nil {
		return nil, err
	}
	if err := prepareTruncate(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// prepareTruncate refuses a non-regular or hardlinked
// open file, then truncates it to empty. The file must
// have been opened without O_TRUNC so a refusal leaves
// the existing bytes — possibly another directory's
// file, via a planted hardlink — untouched.
func prepareTruncate(f *os.File) error {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("safefile: entry is not a regular file")
	}
	if nlink, known := hardlinkCount(info); known && nlink > 1 {
		return ErrHardlinked
	}
	return f.Truncate(0)
}
