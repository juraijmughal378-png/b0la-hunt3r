package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Wave 6B cmd-surface guards (2026-12-22): secret echo
// and path traversal at the CLI boundary.
//
// errNoEcho renders err with every occurrence of the
// given operator-supplied strings (file paths, flag
// values) replaced by "<redacted>". Internal loaders
// embed the path they were handed in their errors
// ("open <path>: no such file", "<path> does not
// contain..."), and a path can itself carry a secret
// (token-<value>.json) — errors get logged and pasted
// into reports, so the path must not ride along. The
// diagnostic shape survives; only the echo is removed.
// A long base name is scrubbed too, in case an error
// names only the file; short bases are left alone so a
// file called "a" does not mangle the whole message.
func errNoEcho(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, secret, "<redacted>")
		if base := filepath.Base(secret); len(base) >= 12 && base != secret {
			s = strings.ReplaceAll(s, base, "<redacted>")
		}
	}
	return s
}

// flagNameOnly returns the flag name from an argument
// with any =value stripped, for "unrecognised argument"
// errors: the value may be a secret the operator pasted
// after a mistyped flag.
func flagNameOnly(arg string) string {
	name, _, _ := strings.Cut(arg, "=")
	return name
}

// writeFileAtomicPerm writes raw to path via a
// same-directory temp file + rename at perm. Rename
// replaces the destination entry itself, so a planted
// symlink at path is replaced rather than followed —
// the link target, which may live outside the directory
// the operator pointed at, is never truncated. A plain
// os.WriteFile/os.Create follows the link. The temp
// file starts 0600 (CreateTemp) and is chmodded to perm
// before the rename, so the content is never visible at
// a wider mode than perm, and a crash mid-write leaves
// the previous file whole.
func writeFileAtomicPerm(path string, raw []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".b0la-out-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// refuseSymlinkTarget reports an error when path exists
// as a symlink (or a non-regular file). Kept as a
// fail-early CLI check before recorder.DumpExchanges,
// which since wave 20B refuses non-regular destinations
// and replaces atomically itself; this guard only makes
// the refusal happen before the export is attempted.
func refuseSymlinkTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("output path exists and is not a regular file; refusing")
	}
	return nil
}

// recordExportPath is the per-identity export path for
// `record`: <outDir>/<label>.json. The label comes from
// the flows file, whose validation only rejects padding
// and control runes — a label like "../../evil" passed
// it and filepath.Join walked the export (private
// response bodies) out of --out-dir. Refuse any label
// that is not a single plain file-name component, and
// verify containment after the join as a second belt.
func recordExportPath(outDir, label string) (string, bool) {
	if label == "" || label == "." || label == ".." ||
		strings.ContainsAny(label, "/\\\x00") ||
		filepath.Base(label) != label {
		return "", false
	}
	path := filepath.Join(outDir, label+".json")
	rel, err := filepath.Rel(outDir, path)
	if err != nil || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return path, true
}
