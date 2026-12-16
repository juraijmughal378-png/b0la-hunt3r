// Package canaryfile persists a canary marker to a local
// marker file so a minted marker can survive between the
// planting step and a later replay/verification step.
//
// A marker is a secret: whoever holds it can recognise (or
// forge the appearance of) the owner's private object. The
// file is therefore treated like a credential file — parent
// directory created 0700, file written 0600, replaced
// atomically via a temp file in the same directory plus
// rename, and never overwritten unless the caller says so
// explicitly. Errors and diagnostics carry only the
// marker's SHA-256 hash (canary.Hash), never the raw marker,
// matching the canary package's reporting rule.
package canaryfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// FileMode is the permission mode marker files are written
// with: owner read/write, nothing for group or other.
const FileMode os.FileMode = 0o600

// DirMode is the permission mode a newly created parent
// directory gets: owner access only.
const DirMode os.FileMode = 0o700

// ErrExists is returned by Write when the marker file
// already exists and force is false.
var ErrExists = errors.New("canary marker file already exists")

// Write stores marker at path as marker + newline.
//
// The marker must be well-formed (canary.Valid); anything
// else is refused before the filesystem is touched. If path
// already exists, Write refuses unless force is true, so a
// live marker is never silently replaced. The parent
// directory is created 0700 if needed. The write is atomic:
// the content goes to a temp file in the same directory
// (mode 0600), is flushed to disk, then moved into place,
// so a crash or concurrent reader never sees a partial
// marker. Without force the move is a hard link, which
// fails if path appeared in the meantime — a check-then-
// rename would let concurrent writers silently overwrite
// each other; with force it is a rename over path.
func Write(path, marker string, force bool) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("canary marker file path is required")
	}
	if !canary.Valid(marker) {
		return fmt.Errorf("%w: hash %s", canary.ErrInvalidMarker, canary.Hash(marker))
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return fmt.Errorf("create canary marker directory: %w", err)
	}

	if info, err := os.Lstat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("canary marker path %s is a directory", path)
		}
		if !force {
			return fmt.Errorf("%w: %s (pass force to replace it)", ErrExists, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat canary marker file: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".canary-marker-*")
	if err != nil {
		return fmt.Errorf("create temp canary marker file: %w", err)
	}
	tmpName := tmp.Name()
	// On any failure below, the temp file must not linger
	// holding a raw marker. After a successful rename this
	// remove is a harmless no-op (the name no longer exists).
	defer os.Remove(tmpName)

	// CreateTemp already creates 0600; chmod explicitly so
	// the guarantee does not depend on that implementation
	// detail or on the process umask.
	if err := tmp.Chmod(FileMode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp canary marker file: %w", err)
	}
	if _, err := tmp.WriteString(marker + "\n"); err != nil {
		tmp.Close()
		return fmt.Errorf("write canary marker file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync canary marker file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close canary marker file: %w", err)
	}
	if force {
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("rename canary marker file into place: %w", err)
		}
	} else if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s (pass force to replace it)", ErrExists, path)
		}
		return fmt.Errorf("link canary marker file into place: %w", err)
	}
	syncDir(dir)
	return nil
}

// maxMarkerFileBytes bounds what Read will load. A marker
// file is a 44-byte marker plus whitespace; anything larger
// is not one, and loading it unbounded would let a huge or
// special file exhaust memory or block the reader.
const maxMarkerFileBytes = 4096

// Read loads the marker stored at path. Surrounding
// whitespace (including the trailing newline Write adds and
// a UTF-8 BOM) is trimmed; the remaining content must be
// exactly one well-formed marker, otherwise Read fails
// rather than handing back something the oracle would
// never match. The path itself must be a regular file: a
// symlink can be repointed at another file, and a FIFO or
// device can block or stream forever.
func Read(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("canary marker file path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("read canary marker file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("canary marker path %s is not a regular file (mode %s)", path, info.Mode())
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read canary marker file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMarkerFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read canary marker file: %w", err)
	}
	if len(data) > maxMarkerFileBytes {
		return "", fmt.Errorf("canary marker file %s is larger than %d bytes; not a marker file",
			path, maxMarkerFileBytes)
	}
	marker := strings.TrimSpace(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	if !canary.Valid(marker) {
		return "", fmt.Errorf("%w in %s: hash %s",
			canary.ErrInvalidMarker, path, canary.Hash(marker))
	}
	return marker, nil
}

// CheckPermissions reports whether the marker file at path
// is locked down to mode 0600 or stricter — i.e. no group
// or other access, no execute bits, and no setuid/setgid/
// sticky bits — along with a human-readable explanation.
// A missing or non-regular file (including a symlink,
// however locked-down its target) reports false.
func CheckPermissions(path string) (bool, string) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Sprintf("cannot stat %s: %v", path, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file (mode %s)", path, info.Mode())
	}
	mode := info.Mode().Perm()
	if extra := info.Mode() & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky); extra != 0 {
		return false, fmt.Sprintf("mode %04o with special bits %s: marker file must be 0600 or stricter",
			mode, extra)
	}
	if mode&^FileMode != 0 {
		return false, fmt.Sprintf("mode %04o is too open: group/other or execute access exposes the marker; want 0600 or stricter",
			mode)
	}
	if mode == FileMode {
		return true, "mode 0600: owner read/write only"
	}
	return true, fmt.Sprintf("mode %04o: stricter than 0600, owner-only", mode)
}

// syncDir best-effort fsyncs a directory so the rename is
// durable. Failure is not fatal: the marker is already in
// place, and some filesystems do not support directory sync.
func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Sync()
}
