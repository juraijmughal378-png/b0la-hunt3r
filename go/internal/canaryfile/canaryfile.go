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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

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
	// Refuse before creating anything when the nearest
	// existing ancestor is a symlink (review 2026-12-26):
	// MkdirAll through "link/newsub" created directories in
	// the link target and bypassed the direct-parent symlink
	// refusal below. An already-existing directory reached
	// through a symlinked ancestor keeps the prior behaviour.
	for probe := dir; ; {
		if info, err := os.Lstat(probe); err == nil {
			if info.Mode()&os.ModeSymlink != 0 && probe != dir {
				return fmt.Errorf("canary marker directory %s would be created through a symlink; refusing", redactMarkers(dir))
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return wrapErr("create canary marker directory", err)
	}
	// A marker file is only as safe as its directory: in an
	// other-writable directory without the sticky bit, anyone
	// can unlink or replace the 0600 file and the next Read
	// returns an attacker's marker. Sticky directories
	// (like /tmp) protect the owner's file and are allowed,
	// as are group-writable ones (a trusted group).
	if info, err := os.Lstat(dir); err != nil {
		return wrapErr("stat canary marker directory", err)
	} else if info.Mode()&os.ModeSymlink != 0 {
		// A symlinked parent can be repointed at a
		// directory the caller never chose.
		return fmt.Errorf("canary marker directory %s is a symlink; refusing to write through it", redactMarkers(dir))
	} else if !info.IsDir() {
		return fmt.Errorf("canary marker directory %s is not a directory", redactMarkers(dir))
	}
	if err := checkAncestors(dir); err != nil {
		return err
	}

	if info, err := os.Lstat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("canary marker path %s is a directory", redactMarkers(path))
		}
		if !force {
			return fmt.Errorf("%w: %s (pass force to replace it)", ErrExists, redactMarkers(path))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return wrapErr("stat canary marker file", err)
	}

	tmp, err := os.CreateTemp(dir, ".canary-marker-*")
	if err != nil {
		return wrapErr("create temp canary marker file", err)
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
		return wrapErr("chmod temp canary marker file", err)
	}
	if _, err := tmp.WriteString(marker + "\n"); err != nil {
		tmp.Close()
		return wrapErr("write canary marker file", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return wrapErr("sync canary marker file", err)
	}
	if err := tmp.Close(); err != nil {
		return wrapErr("close canary marker file", err)
	}
	if force {
		if err := os.Rename(tmpName, path); err != nil {
			return wrapErr("rename canary marker file into place", err)
		}
	} else if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s (pass force to replace it)", ErrExists, redactMarkers(path))
		}
		return wrapErr("link canary marker file into place", err)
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
// device can block or stream forever. The parent must not
// be a symlink either (Write refuses to plant through one,
// so a marker reached through one was not planted by
// Write), and the file mode must satisfy the same
// 0600-or-stricter rule CheckPermissions reports.
func Read(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("canary marker file path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", wrapErr("read canary marker file", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("canary marker path %s is not a regular file (mode %s)", redactMarkers(path), info.Mode())
	}
	if info.Mode().Perm()&^FileMode != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		// A group/other-accessible, executable, or
		// special-bit marker file has already exposed
		// the secret (or was planted by someone else);
		// refuse rather than trust it. This is exactly
		// the rule CheckPermissions reports — the two
		// must never disagree.
		return "", fmt.Errorf("canary marker file %s has mode %v; want 0600 or stricter", redactMarkers(path), info.Mode())
	}
	dir := filepath.Dir(path)
	if dinfo, err := os.Lstat(dir); err != nil {
		return "", wrapErr("stat canary marker directory", err)
	} else if dinfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("canary marker directory %s is a symlink; refusing to read through it", redactMarkers(dir))
	}
	if err := checkAncestors(dir); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", wrapErr("read canary marker file", err)
	}
	defer f.Close()
	// The path could have been swapped between Lstat and
	// Open (e.g. replaced by a symlink to another file):
	// only read the exact file that was checked.
	if opened, err := f.Stat(); err != nil {
		return "", wrapErr("read canary marker file", err)
	} else if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "", fmt.Errorf("canary marker path %s changed while opening; refusing to read it", redactMarkers(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxMarkerFileBytes+1))
	if err != nil {
		return "", wrapErr("read canary marker file", err)
	}
	if len(data) > maxMarkerFileBytes {
		return "", fmt.Errorf("canary marker file %s is larger than %d bytes; not a marker file",
			redactMarkers(path), maxMarkerFileBytes)
	}
	marker := strings.Trim(string(data), " \t\r\n\v\f\ufeff")
	if !canary.Valid(marker) {
		return "", fmt.Errorf("%w in %s: hash %s",
			canary.ErrInvalidMarker, redactMarkers(path), canary.Hash(marker))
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
		return false, redactMarkers(fmt.Sprintf("cannot stat %s: %v", path, err))
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file (mode %s)", redactMarkers(path), info.Mode())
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
	// Directory safety must agree with Read (review
	// 2026-12-26): a 0600 file anyone can replace (symlinked
	// parent, other-writable ancestor) is not locked down.
	dir := filepath.Dir(path)
	if dinfo, err := os.Lstat(dir); err != nil {
		return false, redactMarkers(fmt.Sprintf("cannot stat %s: %v", dir, err))
	} else if dinfo.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("canary marker directory %s is a symlink; the file can be repointed", redactMarkers(dir))
	}
	if err := checkAncestors(dir); err != nil {
		return false, err.Error()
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

// redactMarkers replaces any raw canary marker appearing in
// s (typically inside a caller-supplied path echoed into an
// error) with its hash form, so diagnostics never leak the
// secret they are about.
func redactMarkers(s string) string {
	// Every spelling MaskMarkers collapses — upper-case,
	// percent-encoded, base64, ROT13 — not just the exact
	// canonical form (review 2026-12-26).
	return redactEncodedHexRuns(redactHexRuns(canary.MaskMarkers(s)))
}

// redactEncodedHexRuns masks encoded spellings of a
// 32+-hex-digit body in a diagnostic path (lane BD
// 2026-12-29): percent-encoded or \u-escaped per
// character, fullwidth hex, and base64 (std/url, padded
// or raw) decoding to 32 hex digits. Short sequences and
// ordinary path components are untouched.
func redactEncodedHexRuns(s string) string {
	isHexByte := func(c byte) bool {
		return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' ||
			'A' <= c && c <= 'F'
	}
	hexText := func(decoded string) bool {
		digits := 0
		for i := 0; i < len(decoded); i++ {
			if isHexByte(decoded[i]) {
				digits++
			} else if decoded[i] != '-' && decoded[i] != '_' && decoded[i] != '.' {
				return false
			}
		}
		return digits >= 32
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		// Percent-encoded run: (%XX)+
		if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			j := i
			var decoded strings.Builder
			for j+2 < len(s) && s[j] == '%' && isHexByte(s[j+1]) && isHexByte(s[j+2]) {
				n, _ := strconv.ParseUint(s[j+1:j+3], 16, 8)
				decoded.WriteByte(byte(n))
				j += 3
			}
			if hexText(decoded.String()) {
				b.WriteString("{redacted}")
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		// Unicode-escape run: (\uXXXX)+
		if s[i] == '\\' && i+5 < len(s) && s[i+1] == 'u' &&
			isHexByte(s[i+2]) && isHexByte(s[i+3]) && isHexByte(s[i+4]) && isHexByte(s[i+5]) {
			j := i
			var decoded strings.Builder
			for j+5 < len(s) && s[j] == '\\' && s[j+1] == 'u' &&
				isHexByte(s[j+2]) && isHexByte(s[j+3]) && isHexByte(s[j+4]) && isHexByte(s[j+5]) {
				n, _ := strconv.ParseUint(s[j+2:j+6], 16, 32)
				decoded.WriteRune(rune(n))
				j += 6
			}
			if hexText(decoded.String()) {
				b.WriteString("{redacted}")
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		// Fullwidth/mixed hex run.
		if r, size := utf8.DecodeRuneInString(s[i:]); size > 1 && isFullwidthHex(r) {
			j, digits := i, 0
			for j < len(s) {
				rj, sj := utf8.DecodeRuneInString(s[j:])
				if isFullwidthHex(rj) || sj == 1 && isHexByte(s[j]) {
					digits++
					j += sj
					continue
				}
				if sj == 1 && (s[j] == '-' || s[j] == '_' || s[j] == '.') &&
					j+1 < len(s) {
					if rn, _ := utf8.DecodeRuneInString(s[j+1:]); isFullwidthHex(rn) || isHexByte(s[j+1]) {
						j++
						continue
					}
				}
				break
			}
			if digits >= 32 {
				b.WriteString("{redacted}")
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		// Base64 token carrying a 32-hex body: any
		// 43/44-char window decoding to 32 hex digits.
		if isBase64Byte(s[i]) {
			j := i
			for j < len(s) && isBase64Byte(s[j]) {
				j++
			}
			if j-i >= 43 && base64CarriesHexBody(s[i:j]) {
				b.WriteString("{redacted}")
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isFullwidthHex(r rune) bool {
	return '０' <= r && r <= '９' || 'ａ' <= r && r <= 'ｆ' ||
		'Ａ' <= r && r <= 'Ｆ'
}

func isBase64Byte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		'0' <= c && c <= '9' || c == '+' || c == '/' ||
		c == '-' || c == '_' || c == '='
}

func base64CarriesHexBody(token string) bool {
	if len(token) > 8192 {
		token = token[:8192]
	}
	for _, width := range []int{44, 43} {
		for start := 0; start+width <= len(token); start++ {
			window := token[start : start+width]
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				raw, err := enc.DecodeString(window)
				if err != nil || len(raw) != 32 {
					continue
				}
				hexOnly := true
				for _, c := range raw {
					if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' ||
						'A' <= c && c <= 'F') {
						hexOnly = false
						break
					}
				}
				if hexOnly {
					return true
				}
			}
		}
	}
	return false
}

// redactHexRuns masks a bare run of 32 or more hex digits
// (separators between groups allowed) in a diagnostic
// path: a marker's hex body alone is the whole secret —
// the prefix is a public constant — and a path component
// naming just the body echoed verbatim into errors
// (lane Q 2026-12-29). The canary-sha256: hash form
// MaskMarkers produces is the sanctioned spelling and
// stays. Ordinary path components (short digit runs,
// names) are untouched.
func redactHexRuns(s string) string {
	isHex := func(c byte) bool {
		return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' ||
			'A' <= c && c <= 'F'
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if !isHex(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j, hexDigits := i, 0
		for j < len(s) {
			if isHex(s[j]) {
				hexDigits++
				j++
				continue
			}
			if (s[j] == '-' || s[j] == '_' || s[j] == '.') &&
				j+1 < len(s) && isHex(s[j+1]) {
				j++
				continue
			}
			break
		}
		if hexDigits >= 32 &&
			!strings.HasSuffix(s[:i], "canary-sha256:") {
			b.WriteString("{redacted}")
		} else {
			b.WriteString(s[i:j])
		}
		i = j
	}
	return b.String()
}

// redactedError carries a marker-redacted message while
// preserving errors.Is/As unwrapping to the underlying
// (path-bearing) OS error.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func wrapErr(context string, err error) error {
	// Clone path-bearing errors with redacted paths so
	// errors.As cannot recover a raw marker embedded in
	// a caller-supplied path through Unwrap.
	switch e := err.(type) {
	case *os.PathError:
		clone := *e
		clone.Path = redactMarkers(clone.Path)
		err = &clone
	case *os.LinkError:
		clone := *e
		clone.Old = redactMarkers(clone.Old)
		clone.New = redactMarkers(clone.New)
		err = &clone
	}
	return &redactedError{
		msg: redactMarkers(context + ": " + err.Error()),
		err: err,
	}
}

// checkAncestors refuses a marker directory chain where
// any ancestor is other-writable without the sticky bit:
// anyone could rename the directory and substitute a
// marker file, however locked-down the file itself is.
// Sticky directories (like /tmp) protect the owner's
// entries and are allowed, as are group-writable ones.
func checkAncestors(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	for {
		info, err := os.Stat(abs)
		if err != nil {
			return wrapErr("stat canary marker directory", err)
		}
		if info.Mode().Perm()&0o002 != 0 && info.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("canary marker directory %s is other-writable without the sticky bit; anyone could replace the marker file", redactMarkers(abs))
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return nil
		}
		abs = parent
	}
}
