// Package packverify binds an evidence pack's files
// together with a hash-chain manifest and verifies a
// pack directory against it (Week 4 preparation,
// 2026-12-22).
//
// Why this exists: internal/proofcontract validates
// evidence-pack.json for internal consistency, and
// internal/evidenceindex re-parses it, but nothing bound
// the pack's artefacts to each other. report.md,
// report.html, report.sarif and replay.sh could be
// edited, swapped or truncated after generation —
// replay.sh could even be pointed at a different
// request — and every existing check still passed,
// because each file was only ever looked at alone (or
// not at all).
//
// The manifest (manifest.json, written beside the pack
// files) lists every pack file with its size and
// SHA-256, in canonical sorted order, plus a chain hash
// folded over the entries in order:
//
//	chain0   = SHA256("b0la-hunt3r packverify sha256-chain-v1\n")
//	chainN+1 = SHA256(chainN + "\n" + name + "\n" + size + "\n" + fileSHA256 + "\n")
//
// Editing, adding, removing, renaming or reordering any
// covered file breaks verification. VerifyDir also
// re-runs proofcontract.Parse + Validate on
// evidence-pack.json, so a pack must satisfy BOTH bars:
// internally consistent AND byte-identical to what the
// manifest was built over.
//
// Honest limit: the manifest is unsigned. It proves
// integrity against accidental corruption and against
// edits that do not also rebuild the manifest; it does
// not prove authenticity against someone who can rewrite
// the whole directory. Signing (or publishing the chain
// hash out of band) is the follow-up if packs ever need
// to survive an adversarial handoff.
//
// Guardrails: pure and offline, no network I/O, inputs
// never mutated, deterministic sorted problems, file
// contents never echoed into problems, symlinks and
// non-regular files refused (a symlinked replay.sh is
// not the file the manifest hashed), per-file size cap
// so verification cannot be made to swallow a disk.
package packverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// ManifestFile is the manifest's own name inside a pack
// directory. It is never listed inside itself.
const ManifestFile = "manifest.json"

// PackFile and ReplayFile are the Week 4 artefacts every
// pack directory must carry (see docs/write-verification.md:
// evidence-pack.json + replay.sh + report.md; HTML/SARIF
// are optional extras the manifest still covers when
// present).
const (
	PackFile   = "evidence-pack.json"
	ReplayFile = "replay.sh"
	ReportFile = "report.md"
)

// SchemaVersion and Algorithm stamp generated manifests.
const (
	SchemaVersion = 1
	Algorithm     = "sha256-chain-v1"
)

// MaxFileBytes caps one pack file during directory
// reads. Real packs are kilobytes; the cap exists so a
// hostile or corrupted directory cannot exhaust memory.
const MaxFileBytes = 64 << 20

// MaxPackFiles and MaxPackBytes cap the pack as a whole
// (review3 2026-12-22): the per-file cap alone let a
// directory of thousands of 64 MiB files — or a manifest
// listing hundreds of thousands of entries, each yielding
// a problem line — exhaust memory / flood output. A real
// pack is a handful of artefacts.
const (
	MaxPackFiles = 512
	MaxPackBytes = 256 << 20
)

var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// requiredFiles must be present (and manifest-covered)
// for VerifyDir to pass.
var requiredFiles = []string{PackFile, ReplayFile, ReportFile}

// FileEntry is one manifest-covered file.
type FileEntry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the hash-chain binding over a pack's
// files, in canonical sorted-name order.
type Manifest struct {
	SchemaVersion int         `json:"schema_version"`
	Algorithm     string      `json:"algorithm"`
	Files         []FileEntry `json:"files"`
	ChainSHA256   string      `json:"chain_sha256"`
}

// Result is the verification outcome: valid only with
// zero problems. Problems are sorted, deduplicated and
// never contain file contents.
type Result struct {
	Valid       bool
	Problems    []string
	Files       int    // files the manifest covers
	ChainSHA256 string // manifest chain hash, when readable
}

// BuildManifest builds the manifest over files (name ->
// contents). Names must be flat pack filenames; the
// manifest's own name is reserved. The result is
// deterministic for identical input.
func BuildManifest(files map[string][]byte) (Manifest, error) {
	if len(files) == 0 {
		return Manifest{}, fmt.Errorf("packverify: no files to cover")
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if err := validName(name); err != nil {
			return Manifest{}, err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	m := Manifest{SchemaVersion: SchemaVersion, Algorithm: Algorithm}
	for _, name := range names {
		data := files[name]
		m.Files = append(m.Files, FileEntry{
			Name:   name,
			Size:   int64(len(data)),
			SHA256: hashOf(data),
		})
	}
	m.ChainSHA256 = chainOf(m.Files)
	return m, nil
}

// Marshal renders the manifest as indented JSON with a
// trailing newline, matching evidence-pack.json style.
func (m Manifest) Marshal() ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("packverify: %w", err)
	}
	return append(raw, '\n'), nil
}

// ParseManifest strictly decodes a manifest: unknown
// fields and trailing data are errors, never ignored.
func ParseManifest(data []byte) (Manifest, error) {
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return Manifest{}, fmt.Errorf("packverify: manifest must be a JSON object")
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("packverify: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, fmt.Errorf("packverify: trailing data after manifest")
	}
	if len(m.Files) > MaxPackFiles {
		return Manifest{}, fmt.Errorf("packverify: manifest lists %d files, over the %d-file pack cap", len(m.Files), MaxPackFiles)
	}
	return m, nil
}

// VerifyFiles checks files against the manifest: exact
// set equality (nothing missing, nothing extra), size
// and SHA-256 per file, canonical order, and the chain
// hash. It is the pure core; VerifyDir adds directory
// reading and the proof-contract bar.
func VerifyFiles(m Manifest, files map[string][]byte) Result {
	problems := []string{}
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if m.SchemaVersion != SchemaVersion {
		add("manifest schema_version must be %d, got %d", SchemaVersion, m.SchemaVersion)
	}
	if m.Algorithm != Algorithm {
		add("manifest algorithm must be %q, got %q", Algorithm, m.Algorithm)
	}
	if len(m.Files) == 0 {
		add("manifest covers no files")
	}
	if len(m.Files) > MaxPackFiles {
		add("manifest lists %d files, over the %d-file pack cap", len(m.Files), MaxPackFiles)
	}
	if !hashRe.MatchString(m.ChainSHA256) {
		add("manifest chain_sha256 must be a lowercase SHA-256 hex hash")
	}

	seen := map[string]bool{}
	prev := ""
	for i, e := range m.Files {
		if err := validName(e.Name); err != nil {
			add("manifest files[%d]: %v", i, err)
			continue
		}
		if seen[e.Name] {
			add("manifest lists %s more than once", e.Name)
		}
		seen[e.Name] = true
		if prev != "" && e.Name <= prev {
			add("manifest files are not in canonical sorted order (%s after %s)", e.Name, prev)
		}
		prev = e.Name
		if e.Size < 0 {
			add("manifest %s size must not be negative, got %d", e.Name, e.Size)
		}
		if !hashRe.MatchString(e.SHA256) {
			add("manifest %s sha256 must be a lowercase SHA-256 hex hash", e.Name)
		}
		data, ok := files[e.Name]
		if !ok {
			add("%s is in the manifest but missing from the pack", e.Name)
			continue
		}
		if int64(len(data)) != e.Size {
			add("%s size is %d, manifest says %d", e.Name, len(data), e.Size)
		}
		if hashRe.MatchString(e.SHA256) && hashOf(data) != e.SHA256 {
			add("%s sha256 does not match the manifest (file changed since the pack was built)", e.Name)
		}
	}
	for name := range files {
		if err := validName(name); err != nil {
			add("pack file: %v", err)
			continue
		}
		if !seen[name] {
			add("%s is in the pack but not covered by the manifest", name)
		}
	}
	// The chain is checked over the manifest's own
	// entries as listed, so reordering or editing an
	// entry breaks it even if every file still matches
	// its (edited) entry.
	if hashRe.MatchString(m.ChainSHA256) && len(m.Files) > 0 && chainOf(m.Files) != m.ChainSHA256 {
		add("manifest chain_sha256 does not match its file entries (manifest was edited)")
	}

	sort.Strings(problems)
	problems = dedupe(problems)
	return Result{
		Valid:       len(problems) == 0,
		Problems:    problems,
		Files:       len(m.Files),
		ChainSHA256: m.ChainSHA256,
	}
}

// BuildFromDir reads a pack directory and builds its
// manifest. A CLI writing a fresh pack calls this after
// writing the artefacts, then writes Marshal() output to
// ManifestFile. Symlinks, subdirectories and oversized
// files are errors, not silently skipped.
func BuildFromDir(dir string) (Manifest, error) {
	files, err := readPackDir(dir)
	if err != nil {
		return Manifest{}, err
	}
	return BuildManifest(files)
}

// VerifyDir verifies a pack directory end to end: the
// manifest must exist and cover exactly the files
// present (byte-identical), the Week 4 artefacts
// (evidence-pack.json, replay.sh, report.md) must be
// among them, and evidence-pack.json must still pass
// proofcontract.Parse + Validate. A directory with no
// manifest fails plainly — packs built before this
// package have no integrity binding and must not be
// reported as verified.
func VerifyDir(dir string) Result {
	problems := []string{}
	files, err := readPackDir(dir)
	if err != nil {
		return Result{Problems: []string{err.Error()}}
	}

	var manifestRaw []byte
	if info, lerr := os.Lstat(filepath.Join(dir, ManifestFile)); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		err = fmt.Errorf("packverify: %s is a symlink; pack files must be regular files", ManifestFile)
	} else if lerr == nil {
		manifestRaw, err = readRegular(filepath.Join(dir, ManifestFile), info)
	} else {
		manifestRaw, err = readRegular(filepath.Join(dir, ManifestFile), nil)
	}
	var manifest Manifest
	haveManifest := false
	switch {
	case errors.Is(err, os.ErrNotExist):
		problems = append(problems, ManifestFile+" is missing: this pack has no integrity manifest (built before packverify, or stripped)")
	case err != nil:
		problems = append(problems, fmt.Sprintf("reading %s: %v", ManifestFile, err))
	default:
		m, perr := ParseManifest(manifestRaw)
		if perr != nil {
			problems = append(problems, perr.Error())
		} else {
			manifest, haveManifest = m, true
		}
	}

	chain := ""
	covered := 0
	if haveManifest {
		res := VerifyFiles(manifest, files)
		problems = append(problems, res.Problems...)
		chain, covered = res.ChainSHA256, res.Files
		for _, req := range requiredFiles {
			found := false
			for _, e := range manifest.Files {
				if e.Name == req {
					found = true
					break
				}
			}
			if !found {
				problems = append(problems, "manifest does not cover required pack file "+req)
			}
		}
	}

	// The contract bar runs whether or not the manifest
	// did: an intact-but-invalid pack and a
	// valid-but-tampered pack are both failures, and
	// the report should say which.
	if raw, ok := files[PackFile]; ok {
		pack, perr := proofcontract.Parse(raw)
		if perr != nil {
			problems = append(problems, PackFile+": "+perr.Error())
		} else if res := proofcontract.Validate(pack); !res.Valid {
			for _, p := range res.Problems {
				problems = append(problems, PackFile+": "+p)
			}
		}
	} else if !haveManifest {
		problems = append(problems, PackFile+" is missing from the pack")
	}

	sort.Strings(problems)
	problems = dedupe(problems)
	return Result{
		Valid:       len(problems) == 0,
		Problems:    problems,
		Files:       covered,
		ChainSHA256: chain,
	}
}

// readPackDir reads the flat regular files of a pack
// directory, excluding the manifest itself. Anything
// else — symlink, subdirectory, device, oversized
// file — is an error: verification must look at exactly
// the bytes the manifest hashed, never through a link.
func readPackDir(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		// No %w: the OS error carries the supplied
		// directory path verbatim (escapes included).
		return nil, fmt.Errorf("packverify: reading pack directory failed")
	}
	files := map[string][]byte{}
	var total int64
	for _, e := range entries {
		if e.Name() == ManifestFile {
			continue
		}
		if len(files) >= MaxPackFiles {
			return nil, fmt.Errorf("packverify: pack directory holds more than %d files", MaxPackFiles)
		}
		info, err := e.Info() // Lstat semantics via DirEntry
		if err != nil {
			// %q, never %s (review3 2026-12-22): a
			// crafted filename carrying terminal
			// escapes/newlines must not inject into
			// the terminal or logs via the error.
			return nil, fmt.Errorf("packverify: %q: cannot inspect pack file", e.Name())
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("packverify: %q is a symlink; pack files must be regular files", e.Name())
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("packverify: %q is not a regular file; pack directories are flat", e.Name())
		}
		data, err := readRegular(filepath.Join(dir, e.Name()), info)
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > MaxPackBytes {
			return nil, fmt.Errorf("packverify: pack exceeds the %d-byte total cap", MaxPackBytes)
		}
		files[e.Name()] = data
	}
	return files, nil
}

// readRegular opens path and reads it capped. When want
// is the Lstat result from before the open, the opened
// file must be that same regular file (review3
// 2026-12-22): swapping the entry for a symlink (or a
// different file) between the directory listing and the
// open is refused instead of followed, closing the
// check-then-open race the symlink refusal relies on.
func readRegular(path string, want os.FileInfo) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("packverify: %q: %w", filepath.Base(path), os.ErrNotExist)
		}
		// No raw OS error: it embeds the full supplied
		// path (escapes included) in problem output.
		return nil, fmt.Errorf("packverify: %q: cannot open pack file", filepath.Base(path))
	}
	defer f.Close()
	if want != nil {
		got, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("packverify: reading %q failed", filepath.Base(path))
		}
		if !got.Mode().IsRegular() || !os.SameFile(want, got) {
			return nil, fmt.Errorf("packverify: %q changed while being read; pack files must be stable regular files", filepath.Base(path))
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("packverify: reading %q failed", filepath.Base(path))
	}
	if int64(len(data)) > MaxFileBytes {
		return nil, fmt.Errorf("packverify: %q exceeds the %d-byte pack file cap", filepath.Base(path), MaxFileBytes)
	}
	return data, nil
}

// validName accepts only flat pack filenames: no path
// separators, traversal, absolute paths, control
// characters, or the manifest's own reserved name.
func validName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("empty file name")
	case name == ManifestFile:
		return fmt.Errorf("%s is reserved for the manifest itself", ManifestFile)
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("file name %q must be flat (no path separators)", name)
	case name == "." || name == "..":
		return fmt.Errorf("file name %q is not a pack file", name)
	}
	for _, r := range name {
		// Format/bidi characters too (review3
		// 2026-12-22): a U+202E name spoofs which file
		// a problem line refers to.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("file name %q contains control or format characters", name)
		}
	}
	return nil
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// chainOf folds entries in listed order into the chain
// hash. Order is part of the binding: the same entries
// reordered produce a different chain.
func chainOf(entries []FileEntry) string {
	chain := hashOf([]byte("b0la-hunt3r packverify " + Algorithm + "\n"))
	for _, e := range entries {
		chain = hashOf([]byte(chain + "\n" + e.Name + "\n" +
			strconv.FormatInt(e.Size, 10) + "\n" + e.SHA256 + "\n"))
	}
	return chain
}

func dedupe(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}
