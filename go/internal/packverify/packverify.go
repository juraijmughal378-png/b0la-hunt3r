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
// contents never echoed into problems (and a raw canary
// marker or credential riding in a file *name* is
// redacted from problems and errors, wave10C
// 2026-12-22), symlinks, hardlinks and non-regular
// files refused (a symlinked or hardlinked replay.sh
// is not a file this pack alone owns), per-file size
// cap so verification cannot be made to swallow a
// disk. File modes and timestamps are
// not bound by schema v1: chmod of replay.sh alone is
// not detected.
package packverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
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
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safefile"
)

// ManifestFile is the manifest's own name inside a pack
// directory. It is never listed inside itself.
const ManifestFile = "manifest.json"

// signatureFile is packsign.SignatureFile, spelled out
// here because packsign's tests import this package (an
// import back would cycle). A detached signature can
// never be a manifest-covered file (lane B 2026-12-25):
// the signature signs the chain hash, so a chain folded
// over the signature file's own bytes could only be
// signed by a fixed point that does not exist — yet
// BuildManifest happily sealed manifest.sig.json and
// VerifyFiles verified it, so a pack could present a
// covered "signature" that no key could ever have
// produced for that chain, and evidenceindex's
// assumption that packverify flags an inside signature
// as uncovered was false. The name (any case spelling)
// is reserved like the manifest's own.
const signatureFile = "manifest.sig.json"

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

// MaxManifestBytes caps the manifest document itself
// (wave 2D 2026-12-22): 512 entries of at most 255-byte
// names marshal to well under 256 KiB, so 1 MiB is
// generous headroom that still refuses a manifest padded
// with megabytes of whitespace or attacker-sized strings
// before it is decoded and echoed into problem output.
const MaxManifestBytes = 1 << 20

// maxVerifyProblems bounds VerifyFiles problem output
// (lane H 2026-12-23): the pure core accepted a manifest
// or file map far over the pack caps (ParseManifest and
// readPackDir cap their paths, a direct caller does
// not) and emitted one problem per extra file — 5,001
// lines for a 5,000-file map, unbounded in general.
// Suppressed problems are counted and reported, never
// silently dropped.
const maxVerifyProblems = 2048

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
	m, err := buildManifest(files)
	return m, sanitizeErr(err)
}

func buildManifest(files map[string][]byte) (Manifest, error) {
	if len(files) == 0 {
		return Manifest{}, fmt.Errorf("packverify: no files to cover")
	}
	// The builder refuses everything its own verifier
	// would reject (wave 2D 2026-12-22): sealing a
	// manifest ParseManifest/VerifyFiles then refuse is
	// a sealing bug surfacing at the wrong end.
	if len(files) > MaxPackFiles {
		return Manifest{}, fmt.Errorf("packverify: %d files, over the %d-file pack cap", len(files), MaxPackFiles)
	}
	names := make([]string, 0, len(files))
	folded := map[string]string{}
	var total int64
	for name, data := range files {
		if err := validName(name); err != nil {
			return Manifest{}, err
		}
		if prev, dup := folded[foldKey(name)]; dup {
			return Manifest{}, fmt.Errorf("packverify: file names %q and %q collide on a case-insensitive filesystem", prev, name)
		}
		folded[foldKey(name)] = name
		if int64(len(data)) > MaxFileBytes {
			return Manifest{}, fmt.Errorf("packverify: %q exceeds the %d-byte pack file cap", name, MaxFileBytes)
		}
		total += int64(len(data))
		if total > MaxPackBytes {
			return Manifest{}, fmt.Errorf("packverify: pack exceeds the %d-byte total cap", MaxPackBytes)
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
	m, err := parseManifest(data)
	return m, sanitizeErr(err)
}

func parseManifest(data []byte) (Manifest, error) {
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("packverify: manifest is %d bytes, over the %d-byte manifest cap", len(data), MaxManifestBytes)
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return Manifest{}, fmt.Errorf("packverify: manifest must be a JSON object")
	}
	// Invalid UTF-8 and unpaired-surrogate escapes are
	// silently rewritten to U+FFFD by Go's decoder while
	// strict readers reject or keep them: the same
	// manifest bytes would name different files per
	// reader (lane AP 2026-12-29, mirroring
	// proofcontract.Parse).
	if problem := jsonEncodingProblem(data); problem != "" {
		return Manifest{}, fmt.Errorf("packverify: manifest %s", problem)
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
	// Duplicate keys are parser-ambiguous: Go's decoder
	// takes the last value, other parsers take the
	// first, so a manifest whose meaning depends on the
	// reader is refused (wave 2D 2026-12-22). Key
	// spelling must also be exact (wave10C 2026-12-22):
	// encoding/json matches struct fields
	// case-insensitively, so "SCHEMA_VERSION" beside
	// "schema_version" silently overrode it (last wins)
	// despite DisallowUnknownFields, and a lone
	// case-variant key was accepted as strict. The scan
	// runs after the strict decode, so the shape is
	// already known shallow.
	if err := rejectDuplicateKeys(data); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

var (
	manifestKeys = map[string]bool{
		"schema_version": true, "algorithm": true,
		"files": true, "chain_sha256": true,
	}
	manifestFileKeys = map[string]bool{
		"name": true, "size": true, "sha256": true,
	}
)

// rejectDuplicateKeys walks the JSON token stream and
// refuses any object that repeats a key, and any
// manifest/entry key that is not spelled exactly.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("packverify: manifest must be a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("packverify: %w", err)
		}
		key, _ := ktok.(string)
		if seen[key] {
			return fmt.Errorf("packverify: manifest repeats JSON key %q", truncateEcho(key))
		}
		seen[key] = true
		if !manifestKeys[key] {
			return fmt.Errorf("packverify: manifest key %q is not spelled exactly", truncateEcho(key))
		}
		if key == "files" {
			if err := scanManifestFiles(dec); err != nil {
				return err
			}
		} else if err := scanJSONValue(dec, 1); err != nil {
			return err
		}
	}
	_, err = dec.Token() // closing delimiter
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	return nil
}

// scanManifestFiles consumes the "files" value: an array
// (or null, already decoded as no files) of entry
// objects whose keys must be exact and unrepeated.
func scanManifestFiles(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	if tok == nil {
		return nil // "files": null
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return fmt.Errorf("packverify: manifest files must be an array")
	}
	for dec.More() {
		etok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("packverify: %w", err)
		}
		if delim, ok := etok.(json.Delim); !ok || delim != '{' {
			return fmt.Errorf("packverify: manifest file entry must be an object")
		}
		seen := map[string]bool{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("packverify: %w", err)
			}
			key, _ := ktok.(string)
			if seen[key] {
				return fmt.Errorf("packverify: manifest repeats JSON key %q", truncateEcho(key))
			}
			seen[key] = true
			if !manifestFileKeys[key] {
				return fmt.Errorf("packverify: manifest file key %q is not spelled exactly", truncateEcho(key))
			}
			if err := scanJSONValue(dec, 2); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("packverify: %w", err)
		}
	}
	_, err = dec.Token() // closing delimiter
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("packverify: manifest JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("packverify: %w", err)
			}
			key, _ := ktok.(string)
			if seen[key] {
				return fmt.Errorf("packverify: manifest repeats JSON key %q", truncateEcho(key))
			}
			seen[key] = true
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("packverify: unexpected JSON delimiter %q", string(delim))
	}
	_, err = dec.Token() // closing delimiter
	if err != nil {
		return fmt.Errorf("packverify: %w", err)
	}
	return nil
}

// VerifyFiles checks files against the manifest: exact
// set equality (nothing missing, nothing extra), size
// and SHA-256 per file, canonical order, and the chain
// hash. It is the pure core; VerifyDir adds directory
// reading and the proof-contract bar.
func VerifyFiles(m Manifest, files map[string][]byte) Result {
	problems := []string{}
	suppressed := 0
	add := func(format string, args ...any) {
		if len(problems) >= maxVerifyProblems {
			suppressed++
			return
		}
		// Sanitised as added (wave10C): a marker or
		// credential riding in a file name must not
		// echo raw, and sanitising before the sort
		// keeps problems sorted and deduplicated.
		problems = append(problems, sanitizeEcho(fmt.Sprintf(format, args...)))
	}

	if m.SchemaVersion != SchemaVersion {
		add("manifest schema_version must be %d, got %d", SchemaVersion, m.SchemaVersion)
	}
	if m.Algorithm != Algorithm {
		// Bounded echo: the algorithm string is
		// attacker-sized input, problem lines are not.
		add("manifest algorithm must be %q, got %q", Algorithm, truncateEcho(m.Algorithm))
	}
	if len(m.Files) == 0 {
		add("manifest covers no files")
	}
	if len(m.Files) > MaxPackFiles {
		add("manifest lists %d files, over the %d-file pack cap", len(m.Files), MaxPackFiles)
	}
	if len(files) > MaxPackFiles {
		add("pack holds %d files, over the %d-file pack cap", len(files), MaxPackFiles)
	}
	if !hashRe.MatchString(m.ChainSHA256) {
		add("manifest chain_sha256 must be a lowercase SHA-256 hex hash")
	}

	seen := map[string]bool{}
	folded := map[string]string{}
	prev := ""
	// An over-cap manifest is already invalid; checking
	// only the first cap entries bounds the work a
	// direct caller can make VerifyFiles do.
	entries := m.Files
	if len(entries) > MaxPackFiles {
		entries = entries[:MaxPackFiles]
	}
	for i, e := range entries {
		if err := validName(e.Name); err != nil {
			add("manifest files[%d]: %v", i, err)
			continue
		}
		if seen[e.Name] {
			add("manifest lists %s more than once", e.Name)
		}
		seen[e.Name] = true
		if prevName, dup := folded[foldKey(e.Name)]; dup && prevName != e.Name {
			add("manifest names %s and %s collide on a case-insensitive filesystem", prevName, e.Name)
		} else {
			folded[foldKey(e.Name)] = e.Name
		}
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
		if int64(len(data)) > MaxFileBytes {
			// The verifier refuses what the builder
			// refuses to seal (lane H 2026-12-23): an
			// over-cap file whose size and hash match an
			// edited manifest previously verified.
			add("%s exceeds the %d-byte pack file cap", e.Name, MaxFileBytes)
			continue
		}
		if hashRe.MatchString(e.SHA256) && hashOf(data) != e.SHA256 {
			add("%s sha256 does not match the manifest (file changed since the pack was built)", e.Name)
		}
	}
	// Sorted, so which problems survive the output cap
	// is deterministic, and total size is capped like
	// the builder caps it.
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var totalBytes int64
	for _, name := range names {
		if totalBytes <= MaxPackBytes {
			totalBytes += int64(len(files[name]))
		}
		if err := validName(name); err != nil {
			add("pack file: %v", err)
			continue
		}
		if !seen[name] {
			add("%s is in the pack but not covered by the manifest", name)
		}
	}
	if totalBytes > MaxPackBytes {
		add("pack exceeds the %d-byte total cap", MaxPackBytes)
	}
	// The chain is checked over the manifest's own
	// entries as listed, so reordering or editing an
	// entry breaks it even if every file still matches
	// its (edited) entry.
	if hashRe.MatchString(m.ChainSHA256) && len(m.Files) > 0 && len(m.Files) <= MaxPackFiles && chainOf(m.Files) != m.ChainSHA256 {
		add("manifest chain_sha256 does not match its file entries (manifest was edited)")
	}

	sort.Strings(problems)
	problems = dedupe(problems)
	if suppressed > 0 {
		problems = append(problems, fmt.Sprintf(
			"problems truncated: %d further problems suppressed", suppressed))
		sort.Strings(problems)
		problems = dedupe(problems)
	}
	// Only a hash-shaped chain is reported (lane D
	// 2026-12-23): chain_sha256 is attacker-chosen text
	// in a tampered manifest, and echoing it verbatim
	// into Result (and verify-pack --json) leaked
	// whatever credential or marker was planted there.
	chain := ""
	if hashRe.MatchString(m.ChainSHA256) {
		chain = m.ChainSHA256
	}
	return Result{
		Valid:       len(problems) == 0,
		Problems:    problems,
		Files:       len(m.Files),
		ChainSHA256: chain,
	}
}

// BuildFromDir reads a pack directory and builds its
// manifest. A CLI writing a fresh pack calls this after
// writing the artefacts, then writes Marshal() output to
// ManifestFile. Symlinked entries, subdirectories and
// oversized files are errors, not silently skipped.
func BuildFromDir(dir string) (Manifest, error) {
	files, err := readPackDir(dir)
	if err != nil {
		return Manifest{}, sanitizeErr(err)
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
	anchored, err := openPackDir(dir)
	if err != nil {
		return Result{Problems: []string{sanitizeEcho(err.Error())}}
	}
	defer anchored.Close()
	files, err := readPackFiles(anchored, dir)
	if err != nil {
		return Result{Problems: []string{sanitizeEcho(err.Error())}}
	}

	// The manifest is read through the same anchored
	// descriptor as the files it covers (lane H
	// 2026-12-23), so the directory cannot be swapped
	// between the file reads and the manifest read.
	var manifestRaw []byte
	info, serr := anchored.StatEntry(ManifestFile)
	switch {
	case errors.Is(serr, os.ErrNotExist):
		err = os.ErrNotExist
	case serr != nil:
		// StatEntry refuses a symlink entry by failing
		// the open; classify it for the problem line
		// (message only — nothing is read by path).
		if li, lerr := os.Lstat(dir + "/" + ManifestFile); lerr == nil &&
			li.Mode()&os.ModeSymlink != 0 {
			err = fmt.Errorf("packverify: %s is a symlink; pack files must be regular files", ManifestFile)
		} else {
			err = fmt.Errorf("packverify: %q: cannot inspect pack file", ManifestFile)
		}
	case !info.Mode().IsRegular():
		// Never open it for reading (wave 2D
		// 2026-12-22): a FIFO manifest.json must not
		// wedge verification.
		err = fmt.Errorf("packverify: %s is not a regular file; pack files must be regular files", ManifestFile)
	case info.Size() > MaxManifestBytes:
		err = fmt.Errorf("packverify: %q exceeds the %d-byte pack file cap", ManifestFile, MaxManifestBytes)
	default:
		manifestRaw, err = anchored.ReadRegular(ManifestFile, MaxManifestBytes)
		if errors.Is(err, safefile.ErrHardlinked) {
			// A hardlinked manifest is an alias to an
			// inode outside the pack (2026-12-23): its
			// bytes matching proves nothing about this
			// directory, exactly as a symlinked one.
			err = fmt.Errorf("packverify: %s is hardlinked; pack files must be single-link regular files", ManifestFile)
		} else if err != nil {
			err = fmt.Errorf("packverify: reading %q failed", ManifestFile)
		}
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
			// Name the file: a bare JSON error does not
			// say which pack artefact is corrupt.
			problems = append(problems, ManifestFile+": "+perr.Error())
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

	// Required artefacts must carry content, not just
	// exist (lane B 2026-12-25): a sealed pack whose
	// replay.sh and report.md were empty/whitespace
	// verified clean, presenting a "verified" pack with
	// no replay and no report. evidence-pack.json needs
	// no such check — an empty one fails the contract
	// parse above.
	// Artefact allowlist (review 2026-12-27): sealing
	// refuses stray files, but verification accepted a
	// resealed pack carrying extra covered files (a
	// secret-bearing notes.txt verified clean). Count
	// only — stray names are attacker-chosen.
	stray := 0
	for name := range files {
		switch name {
		case PackFile, ReplayFile, ReportFile, "report.html", "report.sarif":
		default:
			stray++
		}
	}
	if stray > 0 {
		problems = append(problems, fmt.Sprintf("pack carries %d stray file(s) outside the artefact allowlist", stray))
	}

	// Optional artefacts too (review 2026-12-28): a
	// sealed placeholder report.html/report.sarif
	// verified clean beside the required-artefact bar.
	// Second pass: non-empty garbage ("hello" as the
	// HTML report, "{}" as the SARIF log) verified the
	// same way, so the optional artefacts must also
	// carry their own shape — carefully: the pinned
	// minimal shapes (<html></html>,
	// {"version":"2.1.0"}) stay valid, only content
	// that is not even that shape is refused.
	for _, req := range []string{ReplayFile, ReportFile, "report.html", "report.sarif"} {
		raw, ok := files[req]
		if !ok {
			continue
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			problems = append(problems, req+" is empty; a pack must carry real artefacts, not placeholders")
		} else if problem := ArtefactContentProblem(req, raw); problem != "" {
			problems = append(problems, problem)
		}
	}

	for i := range problems {
		problems[i] = sanitizeEcho(problems[i])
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

// jsonEncodingProblem reports why data is not clean
// JSON text encoding — invalid UTF-8 bytes, or a \u
// escape for a lone surrogate — or "" when it is.
// Go's decoder rewrites both to U+FFFD while strict
// readers reject the bytes or keep the surrogate, so
// the document would mean different text per reader
// (lane AP 2026-12-29).
func jsonEncodingProblem(data []byte) string {
	if !utf8.Valid(data) {
		return "is not valid UTF-8"
	}
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 < len(data) && data[i+1] == 'u' && i+5 < len(data) {
				if v, err := strconv.ParseUint(
					string(data[i+2:i+6]), 16, 32); err == nil {
					switch {
					case v >= 0xd800 && v <= 0xdbff:
						if i+11 >= len(data) ||
							data[i+6] != '\\' || data[i+7] != 'u' {
							return "carries an unpaired surrogate escape"
						}
						lo, err := strconv.ParseUint(
							string(data[i+8:i+12]), 16, 32)
						if err != nil || lo < 0xdc00 || lo > 0xdfff {
							return "carries an unpaired surrogate escape"
						}
						i += 11
						continue
					case v >= 0xdc00 && v <= 0xdfff:
						return "carries an unpaired surrogate escape"
					}
				}
			}
			i++ // skip the escaped byte
		}
	}
	return ""
}

// duplicateJSONKeys token-scans one JSON document and
// reports a duplicate object key at any depth (compared
// after decoding, so escaped spellings count), or
// nesting past the scan cap. A malformed document
// reports false; the caller's decode judges it.
func duplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dup, ok := scanDuplicateValue(dec, 0)
	return ok && dup
}

func scanDuplicateValue(dec *json.Decoder, depth int) (bool, bool) {
	if depth > 512 {
		return true, true
	}
	tok, err := dec.Token()
	if err != nil {
		return false, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, true
	}
	dup := false
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false, false
			}
			key, _ := keyTok.(string)
			if seen[key] {
				dup = true
			}
			seen[key] = true
			inner, ok := scanDuplicateValue(dec, depth+1)
			if !ok {
				return false, false
			}
			dup = dup || inner
		}
	case '[':
		for dec.More() {
			inner, ok := scanDuplicateValue(dec, depth+1)
			if !ok {
				return false, false
			}
			dup = dup || inner
		}
	default:
		return false, false
	}
	if _, err := dec.Token(); err != nil {
		return false, false
	}
	return dup, true
}

// ArtefactContentProblem reports why an optional
// artefact's content is not even the shape its name
// claims, or "" when it is (review 2026-12-28 second
// pass). The bar is deliberately the minimum shape,
// not a full parse: report.html must be an HTML
// document (doctype or <html …> … </html>, nothing but
// whitespace after the close) and report.sarif a JSON
// object naming SARIF version 2.1.0 (runs, when
// present, an array). The pinned minimal artefacts
// <html></html> and {"version":"2.1.0"} clear it;
// prose, "{}", "[]" and a script-only file do not.
// Evidence sealing calls this too, so a pack cannot be
// sealed into a state its own verifier rejects. Other
// artefact names have no shape bar here.
//
// Every artefact also clears the raw-marker bar
// (review 2026-12-29): file *names* were scanned for a
// raw canary marker, contents never were, so a sealed
// pack whose report.md carried the raw marker verified
// clean — a "verified" pack leaking the exact proof
// value the redaction attestation says is never stored.
// Plain, percent/entity-encoded and base64/hex/base32
// spellings (the shapes the name sanitiser recognises)
// are refused; the marker itself is never echoed.
func ArtefactContentProblem(name string, data []byte) string {
	if containsRawCanaryMarker(data) {
		return sanitizeEcho(name) +
			" carries a raw canary marker; markers travel only as their SHA-256 hash"
	}
	if artefactCredentialProblem(data) {
		return sanitizeEcho(name) +
			" carries credential material; artefacts travel redacted only"
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	switch name {
	case "report.html":
		lower := bytes.ToLower(trimmed)
		open := bytes.HasPrefix(lower, []byte("<!doctype html")) ||
			bytes.HasPrefix(lower, []byte("<html>")) ||
			bytes.HasPrefix(lower, []byte("<html ")) ||
			bytes.HasPrefix(lower, []byte("<html\t")) ||
			bytes.HasPrefix(lower, []byte("<html\r")) ||
			bytes.HasPrefix(lower, []byte("<html\n"))
		if !open || !bytes.HasSuffix(lower, []byte("</html>")) ||
			bytes.Index(lower, []byte("<html")) < 0 {
			return name + " is not an HTML document; a pack must carry a real HTML report, not garbage"
		}
	case "report.sarif":
		if jsonEncodingProblem(trimmed) != "" {
			return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
		}
		// Duplicate keys anywhere in the log: the
		// version/runs one reader sees must not be
		// hidden by a later duplicate spelling a
		// last-wins decode prefers (lane V second
		// pass, 2026-12-29).
		if duplicateJSONKeys(trimmed) {
			return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
		}
		var log map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&log); err != nil || log == nil {
			return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
		}
		var version string
		if raw, ok := log["version"]; !ok ||
			json.Unmarshal(raw, &version) != nil || version != "2.1.0" {
			return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
		}
		if raw, ok := log["runs"]; ok {
			runs := bytes.TrimSpace(raw)
			if len(runs) == 0 || runs[0] != '[' {
				return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
			}
		}
		if raw, ok := log["$schema"]; ok {
			var schema string
			if json.Unmarshal(raw, &schema) != nil {
				return name + " is not a SARIF 2.1.0 log; a pack must carry a real SARIF report, not garbage"
			}
		}
	}
	return ""
}

// Exact credential names (lane F 2026-12-31): the
// same carriers proofcontract binds in pack free
// text and evidence scrubs from traces. A name must
// end at the separator, so metadata compounds
// (token_type, key_type) stay prose. The scan is a
// hand-rolled exact-name pass, not a regex: the
// alternation form took seconds over a
// placeholder-dense artefact, and a hostile pack
// may carry a 64 MiB report.
var artefactCredNames = map[string]bool{
	"access_token": true, "refresh_token": true,
	"id_token": true, "client_secret": true,
	"api_key": true, "apikey": true,
	"private_key": true, "access_key": true,
	"secret_key": true, "token": true,
	"password": true, "passphrase": true,
	"passwd": true, "pwd": true, "passcode": true,
	"pass": true, "secret": true, "totp": true,
	"otp": true, "pin": true, "jwt": true,
	"sig": true, "csrf": true, "xsrf": true,
	"authcode": true, "mfa_code": true,
	"verification_code": true, "recovery_code": true,
	"backup_code": true, "session": true,
	"session_id": true, "sessionid": true,
	"phpsessid": true, "jsessionid": true,
	"sid": true, "cookie": true, "credential": true,
	"credentials": true, "authorization": true,
	"auth": true, "bearer": true, "signature": true,
	"key": true, "hmac": true, "cvv": true,
	"cvc": true, "assertion": true,
	"client_assertion": true, "saml_response": true,
	"refresh": true, "database_url": true,
	"connection_string": true, "dsn": true,
}

// artefactCredentialProblem reports whether an
// artefact carries a live credential value: an exact
// credential assignment, an XML credential element,
// a bearer/basic value, a known provider token, a
// JWT or a PEM block. Placeholders the real
// artefacts carry (REDACTED, [redacted], <redacted>,
// ***, $ENV_VAR references, {{template}} slots) and
// remediation prose ("password: required") are not
// credentials.
func artefactCredentialProblem(data []byte) bool {
	s := string(data)
	lower := strings.ToLower(s)
	// Known-shape regexes run only behind a literal
	// prefix gate: each shape requires one.
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xox", "akia", "asia",
		"abia", "acca", "aiza", "sk-", "rk_live",
		"rk_test", "whsec_", "npm_", "sg.", "hf_",
		"gocspx-", "ya29.", "xai-", "pypi-", "dop_v1_",
		"shpat_", "sq0",
	} {
		if strings.Contains(lower, prefix) &&
			echoKnownTokenRe.MatchString(s) {
			return true
		}
	}
	if strings.Contains(lower, "private key") &&
		echoPEMRe.MatchString(s) {
		return true
	}
	if strings.Contains(s, "eyJ") && echoJWTRe.MatchString(s) {
		return true
	}
	if (strings.Contains(lower, "hooks.slack") ||
		strings.Contains(lower, "discord")) &&
		echoWebhookRe.MatchString(s) {
		return true
	}
	return artefactCredAssign(lower) ||
		artefactCredXML(lower) ||
		artefactBearer(lower)
}

// artefactCredAssign scans for name<sep>value where
// name is an exact credential name. Separators are
// ':', '=', and the disguised spellings %3d, &#61;
// and &equals; a decoding reader sees as '='.
func artefactCredAssign(s string) bool {
	for i := 0; i < len(s); i++ {
		sepLen := 0
		switch {
		case s[i] == ':' || s[i] == '=':
			sepLen = 1
		case strings.HasPrefix(s[i:], "%3d"):
			sepLen = 3
		case strings.HasPrefix(s[i:], "&#61;"):
			sepLen = 5
		case strings.HasPrefix(s[i:], "&equals;"):
			sepLen = 8
		default:
			continue
		}
		// Name: the [a-z0-9_-] run before the
		// separator, skipping spaces and one quote.
		j := i - 1
		for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
			j--
		}
		var quoteBeforeSep byte
		if j >= 0 && (s[j] == '"' || s[j] == '\'') {
			quoteBeforeSep = s[j]
			j--
		}
		end := j + 1
		for j >= 0 && (s[j] >= 'a' && s[j] <= 'z' ||
			s[j] >= '0' && s[j] <= '9' ||
			s[j] == '_' || s[j] == '-') {
			j--
		}
		name := strings.ReplaceAll(s[j+1:end], "-", "_")
		if !artefactCredName(name) {
			continue
		}
		if j >= 1 && s[j] == '{' && s[j-1] == '$' {
			// Shell parameter expansion
			// (${B0LA_ACCESSED_AS_AUTH:?set …} in
			// replay.sh): the value is an env-var
			// reference, not a credential.
			continue
		}
		if quoteBeforeSep == 0 && j >= 0 &&
			(s[j] == '"' || s[j] == '\'') {
			// The separator sits inside a quoted
			// string that opens before the name
			// (curl -H "Authorization: …" in
			// replay.sh): the value is the text up
			// to the closing quote, never the rest
			// of the artefact. Reading the closing
			// quote of an empty header
			// (-H "Authorization:", the
			// unauthenticated control leg) as the
			// value's opening quote swallowed the
			// following script and refused every
			// legitimate pack (lane I 2026-12-31).
			// A real value inside the quotes still
			// refuses below.
			if k := strings.IndexByte(
				s[i+sepLen:], s[j]); k >= 0 {
				raw := s[i+sepLen : i+sepLen+k]
				if artefactCredentialValue(
					artefactQuotedValue(raw)) {
					return true
				}
				continue
			}
		}
		value, _ := artefactValueAfter(s, i+sepLen)
		// Authorization: Bearer <value> — the scheme
		// word is not the credential; the next token
		// is. A bare scheme with a placeholder after
		// it stays clean.
		switch value {
		case "bearer", "basic", "token", "digest",
			"apikey", "api_key", "api-key":
			rest := s[i+sepLen:]
			if k := strings.Index(rest, value); k >= 0 {
				value, _ = artefactValueAfter(s,
					i+sepLen+k+len(value))
			}
		}
		if artefactCredentialValue(value) {
			return true
		}
	}
	return false
}

// artefactQuotedValue extracts the credential value
// from the text between a separator and its closing
// quote: the first token, skipping an auth scheme
// word (Authorization: Bearer <value> — the scheme is
// not the credential, the next token is).
func artefactQuotedValue(raw string) string {
	value, _ := artefactValueAfter(raw, 0)
	switch value {
	case "bearer", "basic", "token", "digest",
		"apikey", "api_key", "api-key":
		if k := strings.Index(raw, value); k >= 0 {
			value, _ = artefactValueAfter(raw,
				k+len(value))
		}
	}
	return value
}

// artefactCredName reports whether a normalised
// name is an exact credential name or a compound
// ending in one (x_signature, user_passphrase,
// x_api_key); metadata compounds ending in a
// non-credential word (token_type) stay prose.
func artefactCredName(name string) bool {
	for {
		if artefactCredNames[name] {
			return true
		}
		k := strings.IndexByte(name, '_')
		if k < 0 {
			return false
		}
		name = name[k+1:]
	}
}

// artefactValueAfter extracts the value starting at
// or after offset: spaces skipped, a quoted value
// taken whole, a bare value to the first delimiter.
func artefactValueAfter(s string, offset int) (string, int) {
	i := offset
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i >= len(s) {
		return "", i
	}
	if s[i] == '"' || s[i] == '\'' {
		quote := s[i]
		start := i + 1
		for i = start; i < len(s) && s[i] != quote; i++ {
		}
		return s[start:i], i
	}
	start := i
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n', ',', ';', '}', ']',
			'<', '"', '\'':
			return s[start:i], i
		}
		i++
	}
	return s[start:i], i
}

// artefactCredXML scans for <name>value</name> with
// an exact credential element name.
func artefactCredXML(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '<' {
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' ||
			s[j] >= '0' && s[j] <= '9' ||
			s[j] == '_' || s[j] == '-') {
			j++
		}
		name := strings.ReplaceAll(s[i+1:j], "-", "_")
		if !artefactCredName(name) {
			continue
		}
		gt := strings.IndexByte(s[j:], '>')
		if gt < 0 {
			return false
		}
		start := j + gt + 1
		lt := strings.Index(s[start:], "</")
		if lt < 0 {
			continue
		}
		if artefactCredentialValue(
			strings.TrimSpace(s[start : start+lt])) {
			return true
		}
	}
	return false
}

// artefactBearer scans for a bearer/basic scheme
// word followed by a token-shaped value; the prose
// "bearer scheme" is not a credential.
func artefactBearer(s string) bool {
	for _, scheme := range []string{"bearer", "basic"} {
		for at := 0; ; {
			k := strings.Index(s[at:], scheme)
			if k < 0 {
				break
			}
			k += at
			at = k + len(scheme)
			if k > 0 && (s[k-1] >= 'a' && s[k-1] <= 'z' ||
				s[k-1] >= '0' && s[k-1] <= '9' ||
				s[k-1] == '_') {
				continue
			}
			value, _ := artefactValueAfter(s, at)
			if len(value) >= 8 &&
				artefactCredentialValue(value) {
				return true
			}
		}
	}
	return false
}

func artefactCredentialValue(v string) bool {
	v = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), "\"'.,;()[]{}<>"))
	if len(v) < 3 {
		return false
	}
	lower := strings.ToLower(v)
	if strings.Contains(lower, "redacted") ||
		strings.Contains(v, "***") ||
		strings.HasPrefix(v, "$") ||
		strings.HasPrefix(v, "{{") {
		return false
	}
	switch lower {
	case "required", "minimum", "enabled", "disabled",
		"placeholder", "example", "true", "false":
		return false
	}
	return true
}

// containsRawCanaryMarker reports whether data carries
// a raw canary marker in any spelling the echo
// sanitiser recognises: plain/confusable, percent- or
// entity-encoded, split by format/combining characters,
// or encoded whole as a base64/hex/base32 token.
func containsRawCanaryMarker(data []byte) bool {
	s := string(data)
	if echoMarkerRe.MatchString(s) ||
		echoEncodedMarkerRe.MatchString(s) {
		return true
	}
	// UTF-16/32 text interleaves NUL bytes with the
	// marker's ASCII; a reader opening the artefact
	// sees the raw marker plainly, so the NUL-stripped
	// view is judged too (lane AP 2026-12-29).
	if bytes.IndexByte(data, 0) >= 0 {
		view := strings.ReplaceAll(s, "\x00", "")
		if echoMarkerRe.MatchString(view) ||
			echoEncodedMarkerRe.MatchString(view) {
			return true
		}
		for _, token := range echoTokenRe.FindAllString(view, -1) {
			if len(token) >= 60 &&
				redactEchoEncodedToken(token) != token {
				return true
			}
		}
	}
	if strings.IndexFunc(s, func(r rune) bool { return r >= 0x80 }) >= 0 {
		folded := strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) ||
				unicode.Is(unicode.Mn, r) ||
				unicode.Is(unicode.Me, r) {
				return -1
			}
			return r
		}, s)
		if folded != s && echoMarkerRe.MatchString(folded) {
			return true
		}
	}
	for _, token := range echoTokenRe.FindAllString(s, -1) {
		// An encoded marker token is at least the
		// base64 spelling of the 44-char marker.
		if len(token) >= 60 &&
			redactEchoEncodedToken(token) != token {
			return true
		}
	}
	return false
}

// openPackDir anchors a pack directory by descriptor
// (lane H 2026-12-23). Path-based reads re-resolved the
// directory for every file, so swapping the pack
// directory for a symlink mid-verification redirected
// the remaining reads — and the manifest read — into
// whatever the link pointed at. A pack directory the
// operator reaches through a symlink is still their
// explicit choice (as with evidenceindex's root): the
// link is resolved exactly once, then the resolved
// directory is anchored and cannot be redirected. The
// link check looks at the final effective component
// (2026-12-23): Lstat("link/") and Lstat("link/.")
// report the target, so those spellings of the
// operator's link were refused by the anchored open
// while plain "link" verified.
func openPackDir(dir string) (*safefile.Dir, error) {
	effective := dir
	for {
		effective = strings.TrimRight(effective, "/")
		if strings.HasSuffix(effective, "/.") {
			effective = effective[:len(effective)-2]
			continue
		}
		break
	}
	if effective == "" && strings.HasPrefix(dir, "/") {
		effective = "/"
	}
	if info, err := os.Lstat(effective); err == nil &&
		info.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return nil, fmt.Errorf("packverify: reading pack directory failed")
		}
		dir = resolved
	}
	anchored, err := safefile.OpenDir(dir)
	if err != nil {
		// No %w: the OS error carries the supplied
		// directory path verbatim (escapes included).
		return nil, fmt.Errorf("packverify: reading pack directory failed")
	}
	return anchored, nil
}

// readPackDir reads the flat regular files of a pack
// directory, excluding the manifest itself.
func readPackDir(dir string) (map[string][]byte, error) {
	anchored, err := openPackDir(dir)
	if err != nil {
		return nil, err
	}
	defer anchored.Close()
	return readPackFiles(anchored, dir)
}

// readPackFiles reads the flat regular files of an
// anchored pack directory, excluding the manifest
// itself. Anything else — symlink, hardlink,
// subdirectory, device, oversized file — is an error:
// verification must look at exactly the bytes the
// manifest hashed, never through a link or at an inode
// another directory also names. dir is used only to
// classify a refused entry for the error message; no
// bytes are read by path, and it is concatenated, not
// filepath.Join-ed, so a ".." through a symlinked
// ancestor keeps kernel semantics.
func readPackFiles(anchored *safefile.Dir, dir string) (map[string][]byte, error) {
	// Bounded listing (lane D 2026-12-23): the file cap
	// below must bound the directory listing itself, not
	// just the reads after a hostile directory's million
	// names were already in memory. +1 for the manifest.
	names, err := anchored.NamesLimit(MaxPackFiles + 1)
	if errors.Is(err, safefile.ErrTooManyEntries) {
		return nil, fmt.Errorf("packverify: pack directory holds more than %d files", MaxPackFiles)
	}
	if err != nil {
		return nil, fmt.Errorf("packverify: reading pack directory failed")
	}
	sort.Strings(names)
	files := map[string][]byte{}
	var total int64
	for _, name := range names {
		if name == ManifestFile {
			continue
		}
		if len(files) >= MaxPackFiles {
			return nil, fmt.Errorf("packverify: pack directory holds more than %d files", MaxPackFiles)
		}
		info, err := anchored.StatEntry(name)
		if err != nil {
			// %q, never %s (review3 2026-12-22): a
			// crafted filename carrying terminal
			// escapes/newlines must not inject into
			// the terminal or logs via the error.
			if li, lerr := os.Lstat(dir + "/" + name); lerr == nil &&
				li.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("packverify: %q is a symlink; pack files must be regular files", name)
			}
			return nil, fmt.Errorf("packverify: %q: cannot inspect pack file", name)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("packverify: %q is not a regular file; pack directories are flat", name)
		}
		if info.Size() > MaxFileBytes {
			return nil, fmt.Errorf("packverify: %q exceeds the %d-byte pack file cap", name, MaxFileBytes)
		}
		data, err := anchored.ReadRegular(name, MaxFileBytes)
		if err != nil {
			if errors.Is(err, safefile.ErrHardlinked) {
				return nil, fmt.Errorf("packverify: %q is hardlinked; pack files must be single-link regular files", name)
			}
			if strings.Contains(err.Error(), "exceeds") {
				return nil, fmt.Errorf("packverify: %q exceeds the %d-byte pack file cap", name, MaxFileBytes)
			}
			if strings.Contains(err.Error(), "changed while") {
				return nil, fmt.Errorf("packverify: %q changed while being read; pack files must be stable regular files", name)
			}
			return nil, fmt.Errorf("packverify: %q: cannot open pack file", name)
		}
		total += int64(len(data))
		if total > MaxPackBytes {
			return nil, fmt.Errorf("packverify: pack exceeds the %d-byte total cap", MaxPackBytes)
		}
		files[name] = data
	}
	return files, nil
}

// validName accepts only flat pack filenames: no path
// separators, traversal, absolute paths, control
// characters, or the manifest's own reserved name. It
// also refuses names that cannot survive the trip to
// another machine (wave 2D 2026-12-22): invalid UTF-8
// (encoding/json rewrites it to U+FFFD, so distinct
// names collide in the manifest), over the 255-byte
// filesystem name limit, trailing dot/space and Windows
// reserved stems (CON, AUX, NUL, COM1, ...), which
// Windows strips or refuses so report.md. would collide
// with report.md on extraction. Wave10C (2026-12-22)
// adds: a case-variant of the manifest's own name
// (MANIFEST.JSON is the same file as manifest.json on a
// case-insensitive filesystem, so sealing it lets the
// manifest overwrite a covered file), the Windows
// illegal characters <>:"|?* (a colon is an NTFS
// alternate-data-stream separator: report.md:hidden
// hides inside report.md), and combining marks (an NFD
// name collides with its NFC twin on
// normalisation-insensitive filesystems; the NFC
// spelling remains allowed).
func validName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("empty file name")
	case foldKey(name) == foldKey(ManifestFile):
		return fmt.Errorf("%s is reserved for the manifest itself", ManifestFile)
	case foldKey(name) == foldKey(signatureFile):
		return fmt.Errorf("%s is reserved for the detached signature; it cannot be covered by the manifest it signs", signatureFile)
	case strings.ContainsAny(name, `<>:"|?*`):
		return fmt.Errorf("file name %q contains characters Windows refuses or treats as a stream separator", truncateEcho(name))
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("file name %q must be flat (no path separators)", truncateEcho(name))
	case name == "." || name == "..":
		return fmt.Errorf("file name %q is not a pack file", name)
	case !utf8.ValidString(name):
		return fmt.Errorf("file name is not valid UTF-8")
	case len(name) > 255:
		return fmt.Errorf("file name is %d bytes, over the 255-byte filesystem limit", len(name))
	case strings.HasSuffix(name, ".") || strings.HasSuffix(name, " "):
		return fmt.Errorf("file name %q must not end in a dot or space", truncateEcho(name))
	case strings.HasPrefix(name, " ") || strings.HasPrefix(name, ".") ||
		strings.HasPrefix(name, "-"):
		// Review 2026-12-26: a leading space trims away
		// in most listings/tools (spoofing the trimmed
		// name), a leading dot hides the file from
		// ordinary listings (a sealed extra artefact
		// nobody sees), and a leading dash is parsed as
		// an option by shell tooling handed the name.
		// No pack artefact starts with any of them.
		return fmt.Errorf("file name %q must not start with a space, dot or dash", truncateEcho(name))
	case reservedStem(name):
		return fmt.Errorf("file name %q is a reserved device name", truncateEcho(name))
	}
	var prev rune
	for _, r := range name {
		// Format/bidi characters too (review3
		// 2026-12-22): a U+202E name spoofs which file
		// a problem line refers to.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("file name %q contains control or format characters", truncateEcho(name))
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return fmt.Errorf("file name %q contains combining marks (use the composed spelling)", truncateEcho(name))
		}
		// Spacing marks (Mc) were the combining-mark
		// door left open (review 2026-12-28 second
		// pass): a decomposed Mc+Mc sequence (Oriya,
		// Tamil, Malayalam, Bengali vowel signs)
		// NFC-composes to the single-Mc spelling, so
		// both sealed while being one file on a
		// normalisation-insensitive filesystem, and a
		// baseless spacing mark (leading, after the
		// dot or a space) renders on a dotted circle
		// disguising the name. A spacing mark on its
		// base letter is an ordinary Indic name and
		// stays allowed; one with no letter before it
		// — including a second spacing mark, the
		// decomposed spelling — is refused.
		if unicode.Is(unicode.Mc, r) && !unicode.IsLetter(prev) {
			return fmt.Errorf("file name %q contains a spacing mark without a base letter (use the composed spelling)", truncateEcho(name))
		}
		prev = r
		// Hangul jamo sequences compose to the syllable
		// spelling (review 2026-12-28): jamo are Lo, not
		// combining marks, so a jamo name and its syllable
		// twin sealed and verified while being one file
		// on a normalisation-insensitive filesystem — the
		// combining-mark collision through another door.
		// The composed syllable spelling stays allowed.
		if (r >= 0x1100 && r <= 0x11ff) ||
			(r >= 0xa960 && r <= 0xa97f) ||
			(r >= 0xd7b0 && r <= 0xd7ff) {
			return fmt.Errorf("file name %q contains Hangul jamo (use the composed spelling)", truncateEcho(name))
		}
		// Blank-rendering fillers and non-ASCII space
		// separators (review 2026-12-26): Hangul/Braille
		// fillers are Lo/So, NBSP/em/ideographic spaces
		// are Zs — none is control/format, so
		// "report<U+3164>.md" and "report<U+00A0>.md"
		// sealed and verified while rendering as
		// report.md / "report .md" in listings, a second
		// artefact spoofing the real one. A plain ASCII
		// space inside a name stays allowed.
		if (unicode.Is(unicode.Zs, r) && r != ' ') ||
			r == 0x115f || r == 0x1160 || r == 0x2800 ||
			r == 0x3164 || r == 0xffa0 {
			return fmt.Errorf("file name %q contains invisible or space-like characters", truncateEcho(name))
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

// reservedStem reports whether name's stem (before the
// first dot, case-insensitive) is a Windows device name.
func reservedStem(name string) bool {
	stem := name
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM0", "COM1", "COM2", "COM3", "COM4", "COM5",
		"COM6", "COM7", "COM8", "COM9",
		"LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
		"LPT6", "LPT7", "LPT8", "LPT9",
		// Superscript spellings and the console device
		// names are reserved on Windows too (lane H
		// 2026-12-23): COM¹.txt cannot be created there,
		// so a pack carrying it cannot be extracted.
		"COM\u00b9", "COM\u00b2", "COM\u00b3",
		"LPT\u00b9", "LPT\u00b2", "LPT\u00b3",
		"CONIN$", "CONOUT$":
		return true
	}
	return false
}

// foldKey is the case-fold canonical form of a name:
// two names with the same foldKey are the same file on
// a case-insensitive filesystem.
func foldKey(name string) string {
	return strings.Map(func(r rune) rune {
		// Canonical representative of r's SimpleFold
		// orbit: its minimum.
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		return min
	}, name)
}

// truncateEcho bounds an attacker-sized string before
// it is quoted into a problem or error line.
func truncateEcho(s string) string {
	const maxEcho = 64
	if len(s) <= maxEcho {
		return s
	}
	return s[:maxEcho] + "..."
}

// Echo sanitising (wave10C 2026-12-22): problem and
// error lines quote attacker-chosen file names, manifest
// keys and algorithm strings. A raw canary marker or a
// credential assignment riding in a name
// (b0la-canary-<hex>.txt, password=<value>.txt dropped
// into a sealed pack) was echoed verbatim by VerifyDir,
// VerifyFiles, BuildManifest and ParseManifest, leaking
// into terminal, logs and any report quoting them.
// evidenceindex already redacted its copy; the
// standalone verifier now does the same at every public
// boundary. Markers travel only as their SHA-256 hash.
//
// Lane H (2026-12-23) found the standalone copy was
// weaker than evidenceindex's: prefixed credential
// names (csrf_token=, oauth_token=, webhook_secret=,
// encryption_key=), sessionid/jsessionid, sig/signature/
// auth/key assignments, URL userinfo and sensitive query
// parameters, marker spellings with + # @ % = ; ~
// separators or Cyrillic/Greek confusable letters,
// percent/HTML-entity-encoded markers, base64/hex/base32
// encodings of a marker as a file name, and
// password-<value> names all echoed raw. The patterns
// below mirror evidenceindex's coverage for the shapes
// a file name or manifest string can carry.
var (
	// Separator class shared by the marker spellings:
	// every punctuation a file name can carry between
	// the marker parts, not just -_ .:/\|.
	// Confusable classes widened (review 2026-12-26):
	// capital I / digit 1 for l, Greek lunate sigma
	// for c, Cyrillic soft sign for b, Armenian ո for
	// n, Cyrillic г for r, ү for y — each rendered
	// the marker with its hex body readable.
	echoMarkerRe = regexp.MustCompile(
		`(?i)[b\x{042c}][0o\x{043e}\x{03bf}][lI1|][a\x{0430}\x{03b1}\x{0251}]` +
			`[-_ .:/\\|+#@%=;~]+` +
			`[c\x{03f2}][a\x{0430}\x{03b1}\x{0251}][n\x{0578}][a\x{0430}\x{03b1}\x{0251}][r\x{0433}][y\x{0443}\x{03b3}\x{04af}]` +
			`[-_ .:/\\|+#@%=;~]+` +
			`(?:[0-9a-f][-_ .:/\\|+#@%=;~]?){31}[0-9a-f]`)
	echoEncodedMarkerRe = regexp.MustCompile(echoEncodedMarkerPattern())
	echoCookieRe        = regexp.MustCompile(
		`(?i)\b(set-cookie|cookie)(\s*:\s*)[^\s;]+(?:\s*;\s*[^\s;=]+=[^;\s]*)*`)
	echoAuthHeaderRe = regexp.MustCompile(
		`(?i)\b(authorization)(\s*[:=]\s*)(?:(bearer|basic|token|apikey|api-key|digest|hmac|negotiate|ntlm|aws4-hmac-sha256)\s+)?[^\s,;]+(?:\s*,\s*[a-z][a-z0-9_-]*=(?:"[^"]*"|[^\s,;]+))*`)
	// Review 2026-12-26: a digit suffix (password2=,
	// token_2=) and a camelCase prefix (myPassword=,
	// oauthToken= — no word boundary or separator for
	// the older alternatives to anchor on) are the same
	// credential assignment; both echoed raw. The
	// camelCase alternative requires the credential
	// word capitalised, so monkey=/keyboard= stay prose.
	echoAssignRe = regexp.MustCompile(
		`(?i)\b(password|passphrase|passwd|pwd|api[_-]?key|apikey|access[_-]?token|` +
			`refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|` +
			`private[_-]?key|secret[_-]?key|jsessionid|phpsessid|` +
			`session[_-]?id|token|secret|session|cookie|hmac|signature|sig|auth|key|` +
			`totp|cvv|cvc|recovery[_-]?code|backup[_-]?code|assertion|` +
			`client[_-]?assertion|saml[_-]?response|refresh|dsn|` +
			`database[_-]?url|connection[_-]?string|` +
			`(?:[a-z][a-z0-9]*[_-])+(?:token|secret|key|cookie|hmac|password|passwd|pwd|session|passphrase|assertion))` +
			`(?:[_-]?[0-9]+)?` +
			`(\s*["']?\s*(?::|=|%3d)\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;})"']+)` +
			`|(?-i:(\b[a-z][a-zA-Z0-9]*?(?:Password|Passphrase|Passwd|Token|Secret|APIKey|ApiKey|Auth|Cookie|Session|Signature|Hmac|Assertion)(?:[_-]?[0-9]+)?))` +
			`(\s*["']?\s*(?::|=|%3d)\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;})"']+)`)
	echoQuerySecretRe = regexp.MustCompile(
		`(?i)((?:[?&#;]|%26|%3f|%23)(?:access_token|refresh_token|id_token|api[_-]?key|apikey|` +
			`client[_-]?secret|private[_-]?key|authorization|password|passwd|pwd|` +
			`token|secret|auth|jsessionid|phpsessid|asp\.net_sessionid|` +
			`connect\.sid|sessionid|session|cookie|signature|sig|key|hmac|` +
			`passphrase|totp|cvv|cvc|recovery[_-]?code|backup[_-]?code|` +
			`assertion|client[_-]?assertion|saml[_-]?response|refresh|` +
			`dsn|database[_-]?url|connection[_-]?string|` +
			`(?:[a-z0-9]+[_-])+(?:token|secret|key|cookie|hmac|password|passwd|pwd|session|auth|signature))` +
			`(?:=|%3d))[^&\s#;]*`)
	echoUserinfoRe = regexp.MustCompile(
		`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	// Separator class widened (review 2026-12-26):
	// password.<value> and password+<value> names
	// echoed raw; prose compounds are excluded in
	// sanitizeEcho as before.
	echoDashSecretRe = regexp.MustCompile(
		`(?i)\b(password|passphrase|passwd|pwd|secret|token|api[-_]?key|signature|sig|auth|key|totp|cvv|assertion|dsn|hmac|refresh)([-_+.~])([A-Za-z0-9][^\s,;]{3,})`)
	echoPasswordIsRe = regexp.MustCompile(
		`(?i)\b(password|passwd|pwd)(\s+is\s+)[^\s,;]+`)
	echoPEMRe = regexp.MustCompile(
		`-----BEGIN [A-Z ]*PRIVATE KEY-----` +
			`(?:(?:\s+(?:[A-Za-z0-9+/=]{16,}|[A-Za-z][A-Za-z-]*:\s*[^\s]+))+` +
			`(?:\s+[A-Za-z0-9+/=]{4,})?` +
			`(?:\s+-----END [A-Z ]*PRIVATE KEY-----)?` +
			`|\s+-----END [A-Z ]*PRIVATE KEY-----)?`)
	echoWebhookRe = regexp.MustCompile(
		`(?i)(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/|discord(?:app)?\.com/api/webhooks/[0-9]+/)[A-Za-z0-9_-]+`)
	echoBearerRe = regexp.MustCompile(
		`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=:-]{4,}`)
	echoKnownTokenRe = regexp.MustCompile(
		`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|` +
			`glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|` +
			`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}|` +
			`sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{32,}|` +
			`rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|` +
			`npm_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|` +
			`hf_[A-Za-z0-9]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{16,}|` +
			`xai-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|` +
			`shpat_[a-f0-9]{32}|sq0(?:atp|csp)-[A-Za-z0-9_-]{16,})\b`)
	echoJWTRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,2}`)
	echoTokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
)

// echoEncodedMarkerPattern matches the marker with any
// character percent-encoded or written as an HTML
// numeric entity, mixed freely with literal spelling:
// b0la%2dcanary-…, %62%30%6c…, &#98;&#48;….
func echoEncodedMarkerPattern() string {
	var b strings.Builder
	b.WriteString("(?i)")
	for _, c := range "b0la" {
		fmt.Fprintf(&b, "(?:%s|%%%02x|&(?:amp;)?#0*%d;?|&(?:amp;)?#[xX]0*%x;?)",
			regexp.QuoteMeta(string(c)), c, c, c)
	}
	sep := `(?:%[0-9a-f]{2}|&(?:amp;)?#\d+;?|&(?:amp;)?#[xX][0-9a-f]+;?|[-_ .:/\\|+#@%=;~])+`
	b.WriteString(sep)
	for _, c := range "canary" {
		fmt.Fprintf(&b, "(?:%s|%%%02x|&(?:amp;)?#0*%d;?|&(?:amp;)?#[xX]0*%x;?)",
			regexp.QuoteMeta(string(c)), c, c, c)
	}
	b.WriteString(sep)
	b.WriteString(`(?:(?:[0-9a-f]|%3[0-9]|%[46][1-6]` +
		`|&(?:amp;)?#0*(?:4[8-9]|5[0-7]|6[5-9]|70|9[7-9]|10[0-2]);?` +
		`|&(?:amp;)?#[xX]0*(?:3[0-9]|4[1-6]|6[1-6]);?)` +
		`(?:%[0-9a-f]{2}|&(?:amp;)?#\d+;?|[-_ .:/\\|+#@%=;~])?){31}` +
		`(?:[0-9a-f]|%3[0-9]|%[46][1-6]` +
		`|&(?:amp;)?#0*(?:4[8-9]|5[0-7]|6[5-9]|70|9[7-9]|10[0-2]);?` +
		`|&(?:amp;)?#[xX]0*(?:3[0-9]|4[1-6]|6[1-6]);?)`)
	return b.String()
}

// markerHexTail returns the marker's 32 hex characters
// from the tail of a matched spelling, whatever
// separators or confusable letters the prefix used.
func markerHexTail(m string) string {
	var tail []byte
	for i := len(m) - 1; i >= 0 && len(tail) < 32; i-- {
		c := m[i]
		if ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F') {
			tail = append(tail, c)
		}
	}
	for i, j := 0, len(tail)-1; i < j; i, j = i+1, j-1 {
		tail[i], tail[j] = tail[j], tail[i]
	}
	return strings.ToLower(string(tail))
}

// echoDisguisedAssignRe matches a credential assignment
// in the folded view sanitizeEchoDisguised builds
// (review 2026-12-28). The name shape mirrors
// echoAssignRe's discipline (token_count stays prose):
// a compound name must end in the credential word, a
// bare short name must be the whole name.
var echoDisguisedAssignRe = regexp.MustCompile(
	`\b(?:[a-z0-9]*(?:token|secret|password|passwd|authorization|cookie|api[-_]?key|session|credential|private[-_]?key|signature|hmac)(?:[_-]?[0-9]+)?` +
		`|pin|pass|jwt|sig|otp|authcode|passcode|auth|key|` +
		`passphrase|totp|cvv|cvc|recovery_code|backup_code|` +
		`assertion|client_assertion|saml_response|refresh|dsn|` +
		`database_url|connection_string|hmac|signature)` +
		`[ \t]*["']?[ \t]*[:=][ \t]*(?:"([^"]*)"|'([^']*)'|([^\s,;})"']+))` +
		`|\b(?:bearer|basic)[ \t]+([a-z0-9._~+/=-]+)`)

var echoLookalikes = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
}

// sanitizeEchoDisguised redacts credential assignments
// whose name or separator is spelled in a disguise the
// plain patterns cannot see (review 2026-12-28:
// pass%77ord=…, password＝…, fullwidth and
// Cyrillic-lookalike names, token&#61;…, zero-width
// splits, a JSON-escaped pass\u0077ord= in a manifest
// string). Escapes decode, fullwidth/lookalike letters
// fold and invisibles drop in a view of s; the
// assignment is found there and its value span rewritten
// in the original. Only runs when a disguise byte is
// present.
func sanitizeEchoDisguised(s string) string {
	// Any '&' can start an entity layer (&amp;#61;
	// carries no "&#" substring), review 2026-12-28
	// second pass.
	trigger := strings.ContainsAny(s, "%\\&")
	if !trigger {
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				trigger = true
				break
			}
		}
	}
	if !trigger {
		return s
	}
	var view []rune
	var starts, ends []int
	push := func(r rune, start, end int) {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
			unicode.Is(unicode.Me, r) {
			return
		}
		switch {
		case r >= '！' && r <= '～':
			r -= '！' - '!'
		case r == '　':
			r = ' '
		}
		if latin, ok := echoLookalikes[r]; ok {
			r = latin
		}
		view = append(view, unicode.ToLower(r))
		starts = append(starts, start)
		ends = append(ends, end)
	}
	for i := 0; i < len(s); {
		if r, n, ok := decodeEchoEscape(s[i:]); ok {
			push(r, i, i+n)
			i += n
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		push(r, i, i+size)
		i += size
	}
	// Review 2026-12-28 second pass: one pass left
	// double-encoded disguises folded halfway
	// (password%253D… viewed as password%3d…), so the
	// value echoed raw. Re-scan the view's own runes
	// for escapes the first pass produced, bounded,
	// merging spans back to the original bytes.
	for pass := 0; pass < 4; pass++ {
		changed := false
		var nextView []rune
		var nextStarts, nextEnds []int
		pushNext := func(r rune, start, end int) {
			if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
				unicode.Is(unicode.Me, r) {
				return
			}
			switch {
			case r >= '！' && r <= '～':
				r -= '！' - '!'
			case r == '　':
				r = ' '
			}
			if latin, ok := echoLookalikes[r]; ok {
				r = latin
			}
			nextView = append(nextView, unicode.ToLower(r))
			nextStarts = append(nextStarts, start)
			nextEnds = append(nextEnds, end)
		}
		for i := 0; i < len(view); {
			end := i + 12
			if end > len(view) {
				end = len(view)
			}
			if r, n, ok := decodeEchoEscape(string(view[i:end])); ok &&
				n > 0 && i+n <= len(view) {
				pushNext(r, starts[i], ends[i+n-1])
				i += n
				changed = true
				continue
			}
			pushNext(view[i], starts[i], ends[i])
			i++
		}
		view, starts, ends = nextView, nextStarts, nextEnds
		if !changed {
			break
		}
	}
	viewStr := string(view)
	offsets := make([]int, len(view)+1)
	for i, r := range view {
		offsets[i+1] = offsets[i] + len(string(r))
	}
	runeAt := func(byteOff int) int {
		lo, hi := 0, len(view)
		for lo < hi {
			mid := (lo + hi) / 2
			if offsets[mid] < byteOff {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo
	}
	type span struct{ start, end int }
	var spans []span
	for _, m := range echoDisguisedAssignRe.FindAllStringSubmatchIndex(viewStr, -1) {
		for g := 1; g <= 4; g++ {
			vs, ve := m[2*g], m[2*g+1]
			if vs < 0 || vs == ve {
				continue
			}
			rs, re := runeAt(vs), runeAt(ve)
			if rs < re && re <= len(view) {
				spans = append(spans, span{starts[rs], ends[re-1]})
			}
		}
	}
	for i := len(spans) - 1; i >= 0; i-- {
		s = s[:spans[i].start] + "[redacted]" + s[spans[i].end:]
	}
	return s
}

// decodeEchoEscape decodes one character escape at the
// start of s: HTML numeric entity, &equals;/&colon;,
// \uXXXX, \xXX or %XX.
func decodeEchoEscape(s string) (rune, int, bool) {
	switch {
	case strings.HasPrefix(s, "&#"), strings.HasPrefix(s, "&amp;#"):
		// &amp;#61; is the entity &#61; with its
		// ampersand itself escaped; fold it back to
		// the entity before decoding (the old trim
		// dropped the '&' and decoded the wrong
		// digits).
		rest := s
		if strings.HasPrefix(s, "&amp;#") {
			rest = "&" + s[len("&amp;"):]
		}
		end := strings.IndexByte(rest, ';')
		if end < 0 || end > 10 {
			return 0, 0, false
		}
		body := rest[2:end]
		var n int64
		var err error
		if strings.HasPrefix(body, "x") || strings.HasPrefix(body, "X") {
			n, err = strconv.ParseInt(body[1:], 16, 32)
		} else {
			n, err = strconv.ParseInt(body, 10, 32)
		}
		if err != nil || n < 0 || n > unicode.MaxRune {
			return 0, 0, false
		}
		return rune(n), len(s) - len(rest) + end + 1, true
	case strings.HasPrefix(s, "&amp;"):
		return '&', 5, true
	case strings.HasPrefix(s, "&equals;"):
		return '=', 8, true
	case strings.HasPrefix(s, "&colon;"):
		return ':', 7, true
	case strings.HasPrefix(s, `\u`) && len(s) >= 6:
		n, err := strconv.ParseInt(s[2:6], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(n), 6, true
	case strings.HasPrefix(s, `\x`) && len(s) >= 4:
		n, err := strconv.ParseInt(s[2:4], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(n), 4, true
	// Doubled backslash: problem lines %q-quote the
	// attacker string, so a literal \u0077 in it arrives
	// here as \\u0077 and must still decode.
	case strings.HasPrefix(s, `\\u`) && len(s) >= 7:
		n, err := strconv.ParseInt(s[3:7], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(n), 7, true
	case strings.HasPrefix(s, `\\x`) && len(s) >= 5:
		n, err := strconv.ParseInt(s[3:5], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(n), 5, true
	case strings.HasPrefix(s, "%") && len(s) >= 3:
		n, err := strconv.ParseInt(s[1:3], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(n), 3, true
	}
	return 0, 0, false
}

func sanitizeEcho(s string) string {
	s = sanitizeEchoDisguised(s)
	s = echoMarkerRe.ReplaceAllStringFunc(s, func(m string) string {
		return "canary-sha256:" + hashOf([]byte("b0la-canary-"+markerHexTail(m)))
	})
	s = echoEncodedMarkerRe.ReplaceAllStringFunc(s, func(m string) string {
		// Peel percent/entity layers to recover the hex
		// tail; a match that does not decode cleanly
		// still fails closed.
		decoded := m
		for i := 0; i < 4; i++ {
			next := decodeEchoEntities(decoded)
			next = decodeEchoPercents(next)
			if next == decoded {
				break
			}
			decoded = next
		}
		if hexPart := markerHexTail(decoded); len(hexPart) == 32 {
			return "canary-sha256:" + hashOf([]byte("b0la-canary-"+hexPart))
		}
		return "[redacted]"
	})
	s = echoCookieRe.ReplaceAllString(s, "$1$2[redacted]")
	s = echoAuthHeaderRe.ReplaceAllString(s, "$1$2$3 [redacted]")
	s = echoUserinfoRe.ReplaceAllString(s, "$1[redacted]@")
	s = echoQuerySecretRe.ReplaceAllString(s, "$1[redacted]")
	s = echoAssignRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := echoAssignRe.FindStringSubmatch(m)
		if parts[1] != "" {
			return parts[1] + parts[2] + "[redacted]"
		}
		// CamelCase alternative: groups 3/4.
		return parts[3] + parts[4] + "[redacted]"
	})
	s = echoDashSecretRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := echoDashSecretRe.FindStringSubmatch(m)
		// Prose compounds (password-reset, token-count,
		// secret-key) name a concept, not a credential.
		value := strings.ToLower(parts[3])
		for _, word := range []string{
			"reset", "policy", "manager", "field", "input",
			"hash", "strength", "expired", "change",
			"recovery", "less", "based", "protected",
			"count", "key", "token", "secret", "auth",
			"header", "based", "file", "name", "value",
			"rotation", "verification", "verify", "check",
			"signature", "sig", "policy", "login",
			"refresh", "endpoint", "flow", "grant",
		} {
			if value == word || strings.HasPrefix(value, word+"-") ||
				strings.HasPrefix(value, word+"_") ||
				strings.HasPrefix(value, word+".") ||
				strings.HasPrefix(value, word+"=") {
				return m
			}
		}
		return parts[1] + parts[2] + "[redacted]"
	})
	s = echoPasswordIsRe.ReplaceAllString(s, "$1$2[redacted]")
	s = echoPEMRe.ReplaceAllString(s, "[redacted]")
	s = echoWebhookRe.ReplaceAllString(s, "[redacted]")
	s = echoBearerRe.ReplaceAllString(s, "$1$2[redacted]")
	s = echoKnownTokenRe.ReplaceAllString(s, "[redacted]")
	s = echoJWTRe.ReplaceAllString(s, "[redacted]")
	s = echoTokenRe.ReplaceAllStringFunc(s, redactEchoEncodedToken)
	return s
}

var echoEntityRe = regexp.MustCompile(
	`&(?:amp;)?#(?:(\d+)|[xX]([0-9a-fA-F]+));?`)

func decodeEchoEntities(s string) string {
	return echoEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := echoEntityRe.FindStringSubmatch(m)
		var n int64
		if parts[1] != "" {
			n, _ = strconv.ParseInt(parts[1], 10, 32)
		} else {
			n, _ = strconv.ParseInt(parts[2], 16, 32)
		}
		if n <= 0 || n > unicode.MaxRune {
			return "\uFFFD"
		}
		return string(rune(n))
	})
}

var echoPercentRe = regexp.MustCompile(`%([0-9a-fA-F]{2})`)

func decodeEchoPercents(s string) string {
	return echoPercentRe.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseInt(m[1:], 16, 32)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
}

// redactEchoEncodedToken replaces a long token that is
// the base64, hex or base32 encoding of a raw marker
// (a file named by the encoding) with the marker's hash
// form. Ordinary long tokens pass through untouched.
func redactEchoEncodedToken(token string) string {
	variants := []string{token,
		strings.ReplaceAll(token, "-", ""),
		strings.ReplaceAll(token, "_", ""),
		strings.NewReplacer("-", "", "_", "").Replace(token)}
	for _, variant := range variants {
		if decoded, ok := decodeEchoHex(variant); ok {
			if m := echoMarkerRe.FindString(decoded); m != "" {
				return "canary-sha256:" + hashOf([]byte("b0la-canary-"+markerHexTail(m)))
			}
		}
		if decoded, ok := decodeEchoBase64(variant); ok {
			if m := echoMarkerRe.FindString(decoded); m != "" {
				return "canary-sha256:" + hashOf([]byte("b0la-canary-"+markerHexTail(m)))
			}
		}
		if decoded, ok := decodeEchoBase32(variant); ok {
			if m := echoMarkerRe.FindString(decoded); m != "" {
				return "canary-sha256:" + hashOf([]byte("b0la-canary-"+markerHexTail(m)))
			}
		}
	}
	return token
}

func decodeEchoHex(token string) (string, bool) {
	if len(token) > 2 && token[0] == '0' &&
		(token[1] == 'x' || token[1] == 'X') {
		token = token[2:]
	}
	if len(token) < 88 {
		return "", false
	}
	for _, c := range token {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f') ||
			('A' <= c && c <= 'F')) {
			return "", false
		}
	}
	raw, err := hex.DecodeString(token[:len(token)/2*2])
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func decodeEchoBase64(token string) (string, bool) {
	core := strings.TrimRight(token, "=")
	if rem := len(core) % 4; rem == 1 {
		core = core[:len(core)-1]
	}
	normalised := strings.NewReplacer("+", "-", "/", "_").Replace(core)
	raw, err := base64.RawURLEncoding.DecodeString(normalised)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func decodeEchoBase32(token string) (string, bool) {
	core := strings.TrimRight(token, "=")
	if len(core) < 70 {
		return "", false
	}
	for _, c := range core {
		if !(('A' <= c && c <= 'Z') || ('2' <= c && c <= '7')) {
			return "", false
		}
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(core)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// sanitizeErr redacts an error's message at a public
// boundary. The wrapped chain is dropped only when
// redaction changed the text; otherwise the original
// error (and errors.Is/As reachability) is preserved.
func sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	if cleaned := sanitizeEcho(err.Error()); cleaned != err.Error() {
		return fmt.Errorf("%s", cleaned)
	}
	return err
}
