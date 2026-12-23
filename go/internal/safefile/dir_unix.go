//go:build linux

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openDirAnchored resolves path's final component
// exactly once, relative to an opened parent, with
// O_NOFOLLOW: a symlink there fails with ELOOP instead
// of being followed into the write. See Dir.
func openDirAnchored(path string, create bool, perm os.FileMode) (*os.File, error) {
	clean := filepath.Clean(path)
	parent, base := filepath.Split(clean)
	if base == "" || base == "." || base == ".." {
		// The path names a directory the operator is
		// already standing in (".", "..", "/"); there
		// is no final component a link could occupy
		// below an opened parent, so open it directly,
		// still refusing a non-directory.
		fd, err := syscall.Open(clean,
			os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), clean), nil
	}
	if parent == "" {
		parent = "."
	}
	if create {
		// Ancestors are the operator's chosen location;
		// create the missing ones as MkdirAll did, then
		// anchor at the final component below.
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return nil, err
		}
	}
	parentFD, err := syscall.Open(parent,
		os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(parentFD)
	if create {
		if err := syscall.Mkdirat(parentFD, base, uint32(perm.Perm())); err != nil &&
			!errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	fd, err := syscall.Openat(parentFD, base,
		os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("safefile: directory is a symlink; refusing to follow it")
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("safefile: path exists and is not a directory; refusing")
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), clean), nil
}

// openEntry opens name relative to the anchored
// directory descriptor, never following a final
// symlink and never blocking on a FIFO/device.
func (d *Dir) openEntry(name string, flags int, perm os.FileMode) (*os.File, error) {
	fd, err := syscall.Openat(int(d.f.Fd()), name,
		flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,
		uint32(perm.Perm()))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (d *Dir) renameEntry(oldName, newName string) error {
	return syscall.Renameat(int(d.f.Fd()), oldName, int(d.f.Fd()), newName)
}

func (d *Dir) unlinkEntry(name string) {
	_ = syscall.Unlinkat(int(d.f.Fd()), name)
}
