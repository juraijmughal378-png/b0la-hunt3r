//go:build !linux

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Fallback for platforms without openat: the same
// refusals, checked by path before each operation.
// The check-then-write swap race is narrowed, not
// closed (see Dir).

// effectiveDirPath strips trailing separators and "/."
// components so the component they would launder is
// the one checked: Lstat("link/.") reports the link
// target, never the link, so a final-component symlink
// spelled with a dot suffix must be refused by looking
// at "link" itself (2026-12-23). ".." components are
// left in place for the kernel/EvalSymlinks to resolve
// through any symlinked ancestor — lexically Cleaning
// them away anchors a different tree.
func effectiveDirPath(path string) string {
	p := path
	for {
		p = strings.TrimRight(p, `/\`)
		if strings.HasSuffix(p, "/.") || strings.HasSuffix(p, `\.`) {
			p = p[:len(p)-2]
			continue
		}
		break
	}
	if p == "" {
		if strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) {
			return string(filepath.Separator)
		}
		return "."
	}
	return p
}

func openDirAnchored(path string, create bool, perm os.FileMode) (*os.File, error) {
	effective := effectiveDirPath(path)
	if info, err := os.Lstat(effective); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlinkDir
		}
		if !info.IsDir() {
			return nil, ErrNotDirectory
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
		info, err := os.Lstat(effective)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlinkDir
		}
		if !info.IsDir() {
			return nil, ErrNotDirectory
		}
	} else {
		return nil, err
	}
	// Open the resolved directory so ".." and symlinked
	// ancestors resolve exactly once, by the kernel's
	// rules, not by lexical collapse.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	return os.Open(resolved)
}

func (d *Dir) openEntry(name string, flags int, perm os.FileMode) (*os.File, error) {
	// Join would lexically Clean a ".." in d.path
	// through a symlinked ancestor into a different
	// tree; plain concatenation keeps kernel semantics.
	path := d.path + string(filepath.Separator) + name
	if flags&os.O_EXCL == 0 {
		// Lane D: OpenWrite no longer passes O_TRUNC
		// (truncation waits for the hardlink check), so
		// key the pre-check on O_EXCL, not O_TRUNC.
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
	sep := string(filepath.Separator)
	return os.Rename(d.path+sep+oldName, d.path+sep+newName)
}

func (d *Dir) unlinkEntry(name string) {
	_ = os.Remove(d.path + string(filepath.Separator) + name)
}
