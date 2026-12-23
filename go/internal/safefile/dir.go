package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

// Dir is a directory anchored by an open file
// descriptor (wave 20C, 2026-12-22).
//
// The evidence-pack writer used to check the pack
// directory by path (Lstat: refuse a symlink, refuse a
// non-empty dir), MkdirAll it, then write each artefact
// by path (temp file + rename inside the directory).
// Every one of those steps re-resolves the path, so the
// check bound nothing: swapping the pack directory for
// a symlink after the Lstat — or planting the link in a
// reused/shared --out-dir before the run reached the
// write — redirected the temp files, the renames and
// finally manifest.json into whatever directory the
// link pointed at, outside the tree the operator chose.
// The per-file rename only ever protected the final
// component; the directory component was followed every
// time.
//
// Dir closes that by resolving the directory exactly
// once: the final component is opened O_NOFOLLOW
// relative to its parent (created with mkdirat first
// when asked), and every artefact is then created,
// renamed, read and sealed relative to that descriptor
// (openat/renameat). Renaming or replacing the path
// afterwards cannot redirect a write: the descriptor
// names the inode, not the path. Ancestor components
// above the final one are still resolved by path —
// they are the operator's chosen location (a symlinked
// ~/out or /tmp is theirs to point at), and anchoring
// starts at the pack directory itself, the component a
// planted link can occupy in a shared output tree.
//
// On platforms without openat the helpers fall back to
// path-based operations with the same symlink refusals
// checked before each write; the swap race is then
// narrowed, not closed, as with OpenRead/OpenWrite.
type Dir struct {
	f    *os.File
	path string // fallback + diagnostics only; never re-resolved on unix
}

// OpenDir opens an existing directory, refusing a
// final-component symlink or a non-directory.
func OpenDir(path string) (*Dir, error) {
	if path == "" {
		// filepath.Clean("") is ".": an empty pack path
		// must not silently anchor the working directory
		// and receive the artefacts (lane H 2026-12-23).
		return nil, fmt.Errorf("safefile: empty directory path")
	}
	f, err := openDirAnchored(path, false, 0)
	if err != nil {
		return nil, err
	}
	return &Dir{f: f, path: path}, nil
}

// CreateDir is OpenDir plus creation: missing ancestors
// are made (0755, as MkdirAll did) and the directory
// itself is created at perm if absent. An existing real
// directory is opened as-is; an existing symlink or
// non-directory at the final component is refused,
// never followed or replaced.
func CreateDir(path string, perm os.FileMode) (*Dir, error) {
	if path == "" {
		return nil, fmt.Errorf("safefile: empty directory path")
	}
	f, err := openDirAnchored(path, true, perm)
	if err != nil {
		return nil, err
	}
	return &Dir{f: f, path: path}, nil
}

// Close releases the anchored descriptor.
func (d *Dir) Close() error { return d.f.Close() }

// Names lists the directory's entries through the
// anchored descriptor, so the listing is of the inode
// that will receive the writes, not of whatever the
// path resolves to later.
func (d *Dir) Names() ([]string, error) {
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return d.f.Readdirnames(-1)
}

// validEntryName accepts only a single plain component:
// artefact names are fixed strings in the pack writer,
// and anything carrying a separator would reintroduce
// path resolution below the anchored directory.
func validEntryName(name string) error {
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, "/\\\x00") {
		// The name is never echoed (lane H 2026-12-23):
		// entry names in a pack directory are
		// attacker-chosen and may carry a raw marker or
		// secret; callers that know the name is safe add
		// it themselves, redacted.
		return fmt.Errorf("safefile: entry name is not a plain file name")
	}
	return nil
}

// StatEntry stats one entry without following it: a
// symlink entry fails the open (ELOOP on unix) instead
// of reporting its target, and a FIFO/device opens
// non-blocking so the caller can refuse it by mode
// rather than hang. A missing entry reports an error
// matching os.ErrNotExist.
func (d *Dir) StatEntry(name string) (os.FileInfo, error) {
	if err := validEntryName(name); err != nil {
		return nil, err
	}
	f, err := d.openEntry(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

// ReadRegular reads one entry capped at capBytes,
// refusing symlinks and non-regular files. The open is
// relative to the anchored directory and O_NOFOLLOW,
// so an entry swapped for a link between a Names
// listing and this read is refused, not followed.
func (d *Dir) ReadRegular(name string, capBytes int64) ([]byte, error) {
	if capBytes < 0 {
		return nil, fmt.Errorf("safefile: negative read cap")
	}
	if err := validEntryName(name); err != nil {
		return nil, err
	}
	f, err := d.openEntry(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("safefile: entry is not a regular file")
	}
	// capBytes+1 overflows at MaxInt64, which made
	// LimitReader yield nothing and ReadRegular return
	// empty content with no error (lane H 2026-12-23).
	limit := capBytes + 1
	if capBytes == math.MaxInt64 {
		limit = math.MaxInt64
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > capBytes {
		return nil, fmt.Errorf("safefile: entry exceeds the %d-byte cap", capBytes)
	}
	// A file mutated during the read must not be sealed
	// or verified as the torn bytes that happened to be
	// read: size or mtime movement refuses the read.
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) ||
		int64(len(data)) != after.Size() {
		return nil, fmt.Errorf("safefile: entry changed while being read")
	}
	return data, nil
}

// OpenWrite opens one entry for writing, creating or
// truncating it, refusing to follow a symlink entry.
// Used for manifest.json inside an anchored pack dir.
// A FIFO or device entry is refused after the
// non-blocking open (lane H 2026-12-23): O_NONBLOCK
// alone let a planted FIFO with a reader accept the
// manifest seal into the pipe, leaving no manifest file
// while the writer reported success.
func (d *Dir) OpenWrite(name string, perm os.FileMode) (*os.File, error) {
	if err := validEntryName(name); err != nil {
		return nil, err
	}
	f, err := d.openEntry(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("safefile: entry is not a regular file")
	}
	return f, nil
}

// WriteFileAtomic writes data to name via an
// O_EXCL temp entry in the same anchored directory,
// chmodded to perm before the renameat that puts it in
// place. Rename replaces the destination entry itself,
// so a planted symlink at name is replaced rather than
// followed, and the temp entry can never be pre-planted
// as a link either (O_EXCL|O_NOFOLLOW). A crash
// mid-write leaves the previous entry whole; the temp
// entry is removed on any failure.
func (d *Dir) WriteFileAtomic(name string, data []byte, perm os.FileMode) error {
	if err := validEntryName(name); err != nil {
		return err
	}
	var tmp *os.File
	var tmpName string
	for attempt := 0; attempt < 100; attempt++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		tmpName = ".b0la-out-" + hex.EncodeToString(raw[:])
		f, err := d.openEntry(tmpName,
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			tmp = f
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if tmp == nil {
		return fmt.Errorf("safefile: cannot create temp entry in pack directory")
	}
	renamed := false
	defer func() {
		// Only a failed write removes the temp entry:
		// after a successful rename the temp name is
		// free, and unlinking it would delete whatever
		// another writer planted there in between.
		if !renamed {
			d.unlinkEntry(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := d.renameEntry(tmpName, name); err != nil {
		return err
	}
	renamed = true
	return nil
}
