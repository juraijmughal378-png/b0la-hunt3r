//go:build linux

package safefile

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

// oPath is Linux O_PATH (010000000), which the std
// syscall package does not export. An O_PATH descriptor
// anchors a directory for openat/mkdirat traversal
// without requiring read permission on it, so an
// execute-only ancestor (a 0711 home directory) still
// walks exactly as path resolution would.
const oPath = 0x200000

// openDirAnchored walks path component by component
// relative to anchored descriptors, with kernel path
// semantics, and opens the final effective component
// O_NOFOLLOW: a symlink there fails instead of being
// followed into the write. See Dir.
//
// The path is never lexically Cleaned (2026-12-23):
// Clean collapses "link/.." to "." and
// "link/../newpack" to "newpack", anchoring the
// working directory or a lexical sibling instead of
// the tree the kernel path names, so a seal or pack
// write landed in the wrong directory entirely. Here
// ".." is opened relative to the descriptor it follows
// (the real parent of a symlinked ancestor's target),
// "." components are stepped over, and trailing "/."
// components are trimmed before the walk so the
// component they would launder — "link/." is the link
// target — is still the final one and still refused.
//
// Ancestors may be symlinks (the operator's chosen
// location) and are opened O_PATH: traversal needs
// search permission only, and each step is anchored, so
// swapping a component after it was walked cannot
// redirect the rest. The final descriptor is O_RDONLY
// for listing and syncing.
func openDirAnchored(path string, create bool, perm os.FileMode) (*os.File, error) {
	comps := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	// Trim trailing "." components: the final effective
	// component is the one before them.
	for len(comps) > 0 && comps[len(comps)-1] == "." {
		comps = comps[:len(comps)-1]
	}
	start := "."
	if strings.HasPrefix(path, "/") {
		start = "/"
	}
	if len(comps) == 0 {
		// ".", "./", "/" itself: no final component a
		// link could occupy below an opened parent.
		fd, err := syscall.Open(start,
			os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), path), nil
	}
	fd, err := syscall.Open(start,
		oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for i, comp := range comps {
		last := i == len(comps)-1
		var next int
		var err error
		switch {
		case comp == ".":
			continue
		case comp == "..":
			// ".." is never a symlink; opening it
			// relative to the walked descriptor gives
			// the real parent, through any symlinked
			// ancestor exactly as the kernel would.
			next, err = openDirAt(fd, comp, last, false)
		case last:
			if create {
				if merr := syscall.Mkdirat(fd, comp, uint32(perm.Perm())); merr != nil &&
					!errors.Is(merr, os.ErrExist) {
					syscall.Close(fd)
					return nil, merr
				}
			}
			next, err = openDirAt(fd, comp, true, true)
			if err != nil {
				classified := classifyFinalDir(fd, comp, err)
				syscall.Close(fd)
				return nil, classified
			}
		default:
			next, err = openAncestorAt(fd, comp, create)
		}
		if err != nil {
			syscall.Close(fd)
			if errors.Is(err, syscall.ENOTDIR) {
				return nil, ErrNotDirectory
			}
			return nil, err
		}
		syscall.Close(fd)
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openDirAt opens comp relative to dirfd as a
// directory: O_RDONLY for the final descriptor (it
// must list and sync), O_PATH for an ancestor step,
// O_NOFOLLOW when the component must not be a symlink.
func openDirAt(dirfd int, comp string, final, nofollow bool) (int, error) {
	flags := syscall.O_DIRECTORY | syscall.O_CLOEXEC
	if final {
		flags |= os.O_RDONLY
	} else {
		flags |= oPath
	}
	if nofollow {
		flags |= syscall.O_NOFOLLOW
	}
	return syscall.Openat(dirfd, comp, flags, 0)
}

// openAncestorAt opens one ancestor component, following
// a symlink there (the operator's chosen location).
// With create, a missing ancestor is made (0755, as
// MkdirAll did) and then opened O_NOFOLLOW: the
// directory this call just created is a real one, and a
// link swapped onto its name in between is refused
// rather than followed. A pre-existing ancestor —
// symlinked out-dir included — is opened as found.
func openAncestorAt(dirfd int, comp string, create bool) (int, error) {
	fd, err := openDirAt(dirfd, comp, false, false)
	if err == nil || !create || !errors.Is(err, os.ErrNotExist) {
		return fd, err
	}
	if merr := syscall.Mkdirat(dirfd, comp, 0o755); merr != nil &&
		!errors.Is(merr, os.ErrExist) {
		return -1, merr
	}
	fd, err = openDirAt(dirfd, comp, false, true)
	if err != nil && errors.Is(err, syscall.ELOOP) {
		return -1, ErrSymlinkDir
	}
	if err != nil && errors.Is(err, syscall.ENOTDIR) {
		// Linux reports ENOTDIR, not ELOOP, for a
		// symlink-to-directory opened with
		// O_DIRECTORY|O_NOFOLLOW; classify by probe.
		if probeErr := probeSymlinkAt(dirfd, comp); probeErr != nil {
			return -1, probeErr
		}
	}
	return fd, err
}

// classifyFinalDir maps a failed final-component open
// to the sentinel refusals. Linux reports ENOTDIR, not
// ELOOP, for a symlink-to-directory opened with
// O_DIRECTORY|O_NOFOLLOW, so ENOTDIR is classified by a
// nofollow probe relative to the same parent: a symlink
// fails it with ELOOP, anything else is simply not a
// directory.
func classifyFinalDir(dirfd int, comp string, err error) error {
	if errors.Is(err, syscall.ELOOP) {
		return ErrSymlinkDir
	}
	if errors.Is(err, syscall.ENOTDIR) {
		if probeErr := probeSymlinkAt(dirfd, comp); probeErr != nil {
			return probeErr
		}
		return ErrNotDirectory
	}
	return err
}

// probeSymlinkAt returns ErrSymlinkDir when comp stands
// for a symlink under dirfd, nil otherwise.
func probeSymlinkAt(dirfd int, comp string) error {
	probe, err := syscall.Openat(dirfd, comp,
		os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		syscall.Close(probe)
		return nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return ErrSymlinkDir
	}
	return nil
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
