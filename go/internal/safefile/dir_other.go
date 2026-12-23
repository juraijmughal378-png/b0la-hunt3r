//go:build !linux

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Fallback for platforms without openat: the same
// refusals, checked by path before each operation.
// The check-then-write swap race is narrowed, not
// closed (see Dir).

func openDirAnchored(path string, create bool, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("safefile: directory is a symlink; refusing to follow it")
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("safefile: path exists and is not a directory; refusing")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else if create {
		if err := os.MkdirAll(path, perm); err != nil {
			return nil, err
		}
		// Re-check after creation: MkdirAll follows a
		// link planted at the final component while it
		// ran, so refuse if that is what now stands
		// there.
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("safefile: directory is a symlink; refusing to follow it")
		}
	}
	return os.Open(path)
}

func (d *Dir) openEntry(name string, flags int, perm os.FileMode) (*os.File, error) {
	path := filepath.Join(d.path, name)
	if flags&os.O_CREATE == 0 || flags&os.O_TRUNC != 0 {
		// Refuse a planted link/non-regular entry
		// rather than follow it (O_EXCL temp creation
		// needs no check: it fails on any existing
		// entry, link included).
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("safefile: entry is not a regular file")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return os.OpenFile(path, flags, perm)
}

func (d *Dir) renameEntry(oldName, newName string) error {
	return os.Rename(filepath.Join(d.path, oldName),
		filepath.Join(d.path, newName))
}

func (d *Dir) unlinkEntry(name string) {
	_ = os.Remove(filepath.Join(d.path, name))
}
