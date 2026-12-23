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
// final-component symlink and never blocking on a FIFO
// or device. The caller must still Stat the result and
// refuse non-regular files: OpenRead only guarantees
// the open itself neither follows nor hangs.
func OpenRead(path string) (*os.File, error) {
	return openRead(path)
}

// OpenWrite opens path for writing, creating or
// truncating it, refusing to follow a final-component
// symlink. Used for manifest.json so a link planted (or
// swapped in) at the manifest path cannot redirect the
// seal outside the pack directory. A FIFO or device at
// path is refused after the non-blocking open (lane H
// 2026-12-23), so the seal cannot be written into a
// pipe whose reader is waiting.
func OpenWrite(path string, perm os.FileMode) (*os.File, error) {
	f, err := openWrite(path, perm)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("safefile: entry is not a regular file")
	}
	return f, nil
}
