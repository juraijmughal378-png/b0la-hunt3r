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
	"sync"
	"unicode"
)

// Sentinel refusals callers may classify with errors.Is
// without echoing the supplied path (lane D 2026-12-23):
// the raw OS errors carry the operator-supplied pack
// path verbatim, which must not ride into CLI output.
var (
	ErrSymlinkDir     = errors.New("safefile: directory is a symlink; refusing to follow it")
	ErrNotDirectory   = errors.New("safefile: path exists and is not a directory; refusing")
	ErrTooManyEntries = errors.New("safefile: directory holds too many entries")
	ErrHardlinked     = errors.New("safefile: entry is hardlinked; refusing to use a shared inode")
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
// once: the path is walked component by component
// relative to anchored descriptors (never lexically
// Cleaned — Clean collapses "link/.." to the working
// directory or a lexical sibling, a different tree from
// the one the kernel path names), the final effective
// component is opened O_NOFOLLOW (created with mkdirat
// first when asked; a trailing "/." does not launder a
// final symlink into an ancestor), and every artefact
// is then created, renamed, read and sealed relative to
// that descriptor (openat/renameat). Renaming or
// replacing the path afterwards cannot redirect a
// write: the descriptor names the inode, not the path.
// Ancestor components above the final one may still be
// symlinks — they are the operator's chosen location
// (a symlinked ~/out or /tmp is theirs to point at),
// resolved once during the walk — and anchoring starts
// at the pack directory itself, the component a planted
// link can occupy in a shared output tree.
//
// On platforms without openat the helpers fall back to
// path-based operations with the same symlink refusals
// checked before each write; the swap race is then
// narrowed, not closed, as with OpenRead/OpenWrite.
type Dir struct {
	// mu serialises every operation against Close
	// (lane D 2026-12-23): openEntry/renameEntry use
	// the raw descriptor number, so an operation racing
	// or following Close could act on an unrelated file
	// that reused the freed descriptor. closed makes
	// use-after-Close a plain error instead.
	mu     sync.Mutex
	closed bool
	f      *os.File
	path   string // fallback + diagnostics only; never re-resolved on unix
}

// lockOpen locks d and refuses a closed Dir. The caller
// must hold the lock for the whole operation and unlock.
func (d *Dir) lockOpen() error {
	if d == nil {
		// Lane S 2026-12-29: a nil Dir (the value a
		// failed OpenDir/CreateDir returns beside its
		// error) panicked here instead of refusing.
		return fmt.Errorf("safefile: directory is closed: %w", os.ErrClosed)
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return fmt.Errorf("safefile: directory is closed: %w", os.ErrClosed)
	}
	return nil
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

// Close releases the anchored descriptor. A second
// Close, and any operation after Close, is an error
// rather than an action on a reused descriptor number.
func (d *Dir) Close() error {
	if d == nil {
		return os.ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return os.ErrClosed
	}
	d.closed = true
	return d.f.Close()
}

// Names lists the directory's entries through the
// anchored descriptor, so the listing is of the inode
// that will receive the writes, not of whatever the
// path resolves to later. Prefer NamesLimit on any
// directory an attacker can populate: Names reads the
// whole listing into memory however large it is.
func (d *Dir) Names() ([]string, error) {
	if err := d.lockOpen(); err != nil {
		return nil, err
	}
	defer d.mu.Unlock()
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return d.f.Readdirnames(-1)
}

// NamesLimit is Names bounded at limit entries (lane D
// 2026-12-23): a hostile pack directory holding
// millions of entries was listed in full before any
// caller's file-count cap ran, so the cap bounded the
// reads but not the listing that preceded them. It
// reads in batches and stops as soon as the limit is
// exceeded, returning the first limit names and an
// error matching ErrTooManyEntries.
func (d *Dir) NamesLimit(limit int) ([]string, error) {
	if limit < 0 {
		return nil, fmt.Errorf("safefile: negative entry limit")
	}
	if err := d.lockOpen(); err != nil {
		return nil, err
	}
	defer d.mu.Unlock()
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names := []string{}
	for len(names) <= limit {
		want := limit + 1 - len(names)
		if want > 128 {
			want = 128
		}
		batch, err := d.f.Readdirnames(want)
		names = append(names, batch...)
		if len(names) > limit {
			return names[:limit], ErrTooManyEntries
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return names, nil
			}
			return nil, err
		}
		if len(batch) == 0 {
			return names, nil
		}
	}
	return names, nil
}

// validEntryName accepts only a single plain component:
// artefact names are fixed strings in the pack writer,
// and anything carrying a separator would reintroduce
// path resolution below the anchored directory.
func validEntryName(name string) error {
	// Duplicate aliases (2026-12-29b): a name that aliases
	// another entry or a device when the pack is extracted
	// on Windows/NTFS — reserved device names, a trailing
	// dot or space, an alternate-data-stream colon — and
	// control characters are not plain names either.
	alias := strings.HasSuffix(name, ".") ||
		strings.HasSuffix(name, " ") ||
		strings.Contains(name, ":")
	for i := 0; i < len(name) && !alias; i++ {
		alias = name[i] < 0x20 || name[i] == 0x7f
	}
	// Unicode aliases (2026-12-29c): bidi/zero-width format
	// characters, combining marks (decomposed spelling) and
	// fullwidth ASCII alias another entry when extracted.
	for _, r := range name {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
			unicode.Is(unicode.Me, r) || r == 0x2028 || r == 0x2029 ||
			(r >= 0xff01 && r <= 0xff5e) {
			alias = true
			break
		}
	}
	if !alias {
		base := name
		if i := strings.Index(base, "."); i >= 0 {
			base = base[:i]
		}
		switch strings.ToUpper(base) {
		case "CON", "PRN", "AUX", "NUL",
			"COM1", "COM2", "COM3", "COM4", "COM5",
			"COM6", "COM7", "COM8", "COM9",
			"LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
			"LPT6", "LPT7", "LPT8", "LPT9":
			alias = true
		}
	}
	if alias || name == "" || name == "." || name == ".." ||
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
	if err := d.lockOpen(); err != nil {
		return nil, err
	}
	defer d.mu.Unlock()
	f, err := d.openEntry(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

// ReadRegular reads one entry capped at capBytes,
// refusing symlinks, hardlinks and non-regular files.
// The open is relative to the anchored directory and
// O_NOFOLLOW, so an entry swapped for a link between a
// Names listing and this read is refused, not followed.
// A hardlinked entry is the alias O_NOFOLLOW cannot
// see (2026-12-23): its bytes belong to an inode some
// other directory also names, so sealing or verifying
// them would bind the pack to a file outside it that
// can change — or be changed through the pack — without
// either side naming the other. Pack files must be
// single-link; a hardlink copy of a pack (cp -al) must
// be re-copied, not verified as an independent pack.
func (d *Dir) ReadRegular(name string, capBytes int64) ([]byte, error) {
	if capBytes < 0 {
		return nil, fmt.Errorf("safefile: negative read cap")
	}
	if err := validEntryName(name); err != nil {
		return nil, err
	}
	if err := d.lockOpen(); err != nil {
		return nil, err
	}
	defer d.mu.Unlock()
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
	if nlink, known := hardlinkCount(info); known && nlink > 1 {
		return nil, ErrHardlinked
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
	// read: size, mtime or ctime movement refuses the
	// read (ctime cannot be restored by utimens, so a
	// same-size edit with its mtime put back, or a
	// hardlink created mid-read, is still caught).
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if nlink, known := hardlinkCount(after); known && nlink > 1 {
		return nil, ErrHardlinked
	}
	if !sameEntryState(info, after) || int64(len(data)) != after.Size() {
		return nil, fmt.Errorf("safefile: entry changed while being read")
	}
	return data, nil
}

// OpenWrite opens one entry for writing, creating or
// truncating it, refusing to follow a symlink entry.
// A FIFO or device entry is refused after the
// non-blocking open (lane H 2026-12-23): O_NONBLOCK
// alone let a planted FIFO with a reader accept the
// manifest seal into the pipe, leaving no manifest file
// while the writer reported success. Truncation happens
// only after the regular-file and hardlink checks
// (lane D 2026-12-23): O_TRUNC at open destroyed a
// hardlinked outside file's contents before any check
// could refuse the shared inode. Prefer
// WriteFileAtomic/WriteFileExclusive for pack artefacts:
// rename/exclusive-create never share an inode at all.
func (d *Dir) OpenWrite(name string, perm os.FileMode) (*os.File, error) {
	if err := validEntryName(name); err != nil {
		return nil, err
	}
	if err := d.lockOpen(); err != nil {
		return nil, err
	}
	defer d.mu.Unlock()
	f, err := d.openEntry(name, os.O_WRONLY|os.O_CREATE, perm.Perm())
	if err != nil {
		return nil, err
	}
	if err := prepareTruncate(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// WriteFileExclusive creates name with data at perm,
// refusing if any entry already stands there — regular,
// symlink, FIFO or directory (lane D 2026-12-23). It is
// the anchored form of O_CREATE|O_EXCL for sealing a
// manifest that must not overwrite an existing one: the
// check and the creation are one openat, so a manifest
// planted between a caller's existence check and the
// write is refused, never clobbered or followed. A
// failed write removes the entry it created (verified
// by identity first), so no torn manifest is left for a
// later run to trip over.
func (d *Dir) WriteFileExclusive(name string, data []byte, perm os.FileMode) error {
	if err := validEntryName(name); err != nil {
		return err
	}
	if err := d.lockOpen(); err != nil {
		return err
	}
	defer d.mu.Unlock()
	f, err := d.openEntry(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm.Perm())
	if err != nil {
		return err
	}
	created, serr := f.Stat()
	fail := func(err error) error {
		f.Close()
		// Remove only the entry this call created: if
		// the name now stands for a different inode,
		// another writer replaced it and it is theirs.
		if serr == nil {
			if cur, oerr := d.openEntry(name, os.O_RDONLY, 0); oerr == nil {
				if info, ierr := cur.Stat(); ierr == nil && os.SameFile(created, info) {
					d.unlinkEntry(name)
				}
				cur.Close()
			}
		}
		return err
	}
	if serr != nil {
		return fail(serr)
	}
	if err := f.Chmod(perm.Perm()); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		// The bytes may be whole; leaving the entry is
		// fail-closed at verify time, deleting a
		// possibly-complete seal is not obviously safer.
		return err
	}
	return d.f.Sync()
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
	if err := d.lockOpen(); err != nil {
		return err
	}
	defer d.mu.Unlock()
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
	// Perm bits only (lane D): a caller passing
	// setuid/sticky mode bits must not mint a
	// setuid pack artefact.
	if err := tmp.Chmod(perm.Perm()); err != nil {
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
	// Sync the directory itself (lane D): syncing the
	// temp file alone does not make the rename durable,
	// so a crash could resurrect the previous entry
	// beside a manifest sealed over the new bytes.
	return d.f.Sync()
}
