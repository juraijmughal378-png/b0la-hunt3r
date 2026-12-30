// Package evidenceindex indexes a directory of evidence
// packs into a summary.
//
// Layout expected: root itself may be a single pack
// directory, and/or each immediate subdirectory of root
// is a pack directory. A pack directory contains an
// evidence-pack.json file in proofcontract format.
// Scan looks at root plus exactly one level below it —
// deeper nesting is ignored, so a pack's own artefact
// subdirectories are never mistaken for packs.
//
// Root is included only when it actually contains an
// evidence-pack.json (a plain container root is not a
// failed pack). Every immediate subdirectory, however,
// is expected to be a pack: one without an
// evidence-pack.json is reported as an invalid entry
// rather than silently skipped, so an incomplete or
// half-written pack cannot hide from the index.
// Symlinked subdirectories are not followed.
//
// Each pack is parsed strictly (proofcontract.Parse) and
// validated (proofcontract.Validate). A pack carrying a
// packverify manifest (manifest.json, sealed at write
// time since 2026-12-22) must also pass
// packverify.VerifyDir: a sealed pack whose artefacts
// were edited, swapped or added to after generation
// indexes as invalid with the integrity problems named,
// however clean evidence-pack.json still looks alone
// (wave 2D 2026-12-22). A pack with no manifest is a
// legacy pack: it is indexed on the contract bar alone,
// exactly as before — stripping a manifest therefore
// evades the index's integrity bar, and verify-pack
// (which refuses manifest-less packs outright) remains
// the hard check before a pack is trusted. The index
// does say so, though (lane B 2026-12-25): every entry
// records manifest presence and whether integrity
// actually verified, rendered in its own column, so a
// legacy pack no longer presents identically to a
// sealed one beside the same Valid=yes. A pack that fails
// to parse yields an invalid entry with the parse error
// as its sole problem and no summary fields filled in,
// since nothing in it can be trusted. A pack that parses
// but fails validation still contributes its summary
// fields alongside its problems, so the index shows what
// the pack claims to be and why it does not meet the bar.
//
// Signed and unsigned packs must not look the same in
// the index (lane I 2026-12-24): each entry records
// whether a detached signature file (packsign's
// manifest.sig.json) sits inside the pack directory or
// beside it (in its parent directory), plus the pack's
// generated_at, reproduction run count and run-timestamp
// count. The index holds no key and never reads or
// verifies the signature file — presence is recorded and
// rendered as explicitly not verified; verify-pack
// --signature with an out-of-band key is the check.
// A signature file in a shared parent directory is
// therefore attributed to every pack under that parent:
// presence says a signature document is there, never
// that it covers this pack.
//
// Guardrails: read-only and offline, no network I/O,
// deterministic output (entries sorted by directory with
// full-field tie-breaking, problems sorted and
// deduplicated). The index must never become the leak:
// raw canary markers — including uppercase, separator,
// fullwidth, percent-encoded, HTML-entity, base64, base32
// and hex spellings (chunked and 0x-prefixed included) —
// and ordinary secrets/tokens (bearer/basic credentials,
// credential assignments, URL userinfo and sensitive
// query parameters, JWTs, known token shapes, PEM
// private-key blocks) are
// redacted from every stored field, problem, rendered
// cell and Scan error. A summary field that needed such
// redaction also marks its entry invalid. Fields,
// problem lists and the entry count are bounded, with
// truncation reported rather than silent.
package evidenceindex

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safefile"
)

// PackFile is the file name expected inside each pack
// directory.
const PackFile = "evidence-pack.json"

// maxPackBytes caps a pack file read: a proof pack is a
// small JSON document, and an unbounded read of a hostile
// or corrupt file must not exhaust memory.
const maxPackBytes = 8 << 20

// Bounds for what the index stores and renders. A summary
// field, a problem line or a directory path longer than
// its cap is truncated with a visible marker; the problem
// list and the entry count are capped the same way, so a
// hostile pack or root cannot bloat the index without
// bound, and nothing is dropped silently.
const (
	maxFieldBytes  = 1024
	maxDirBytes    = 4096
	maxProblems    = 64
	maxEntries     = 10000
	maxJSONDepth   = 64
	maxRedactBytes = 256 << 10
	// maxScannedNames bounds one directory listing
	// (review 2026-12-26): Scan and packGrandchildren
	// used os.ReadDir, reading every name of a hostile
	// root into memory before the entry cap ran — the
	// cap bounded indexed packs, not the listing. Past
	// the bound the index reports truncation instead
	// of looking complete.
	maxScannedNames = 20000
)

// Entry is one indexed pack directory.
type Entry struct {
	Dir          string
	Title        string
	Severity     string
	OWASP        string
	CWE          string
	Owner        string
	AccessedAs   string
	MarkerSHA256 string
	Verdict      string
	Rule         string
	// GeneratedAt is the pack's generated_at claim
	// (empty for legacy packs and unparseable ones),
	// redacted and bounded like every summary field.
	GeneratedAt string
	// ReproductionRuns is the pack's claimed
	// reproduction.runs; RunTimestamps is how many
	// per-run timestamps it carries (a count only —
	// the stamps themselves stay in the pack). Both
	// are zero when the pack did not parse.
	ReproductionRuns int
	RunTimestamps    int
	// SignedFilePresent reports only that a regular
	// manifest.sig.json file sits inside the pack
	// directory or beside it in the parent directory.
	// It is never read or verified by the index (no
	// key here) and does not make an entry valid.
	SignedFilePresent bool
	// ManifestPresent reports that a manifest.json was
	// found in the pack directory (or could not be
	// inspected, which fails closed as present but
	// unverified). IntegrityVerified reports that
	// packverify.VerifyDir passed for the pack as
	// scanned. A legacy pack with no manifest is
	// indexed on the contract bar alone and must not
	// present like a sealed, integrity-verified pack
	// (lane B 2026-12-25): both used to render simply
	// Valid=yes with no integrity column at all.
	ManifestPresent   bool
	IntegrityVerified bool
	Valid             bool
	Problems          []string
}

// Scan indexes root and its immediate subdirectories as
// described in the package documentation. Entries are
// sorted by Dir, with the remaining fields as tie-breakers
// so even entries whose directories collide after
// redaction have a canonical order. An error is returned
// only when root itself cannot be read or is not a
// directory; problems with individual packs are reported
// in their entries, never as a Scan error. Error text is
// redacted like any other index output, so a
// secret-bearing path is not echoed back.
func Scan(root string) ([]Entry, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, scanError(err)
	}
	if !info.IsDir() {
		cleaned, _ := cleanField(root, maxDirBytes, true, false)
		return nil, &redactedError{
			msg: fmt.Sprintf("evidence index: %s is not a directory", cleaned),
		}
	}
	root = filepath.Clean(root)

	entries := []Entry{}
	if _, err := os.Lstat(filepath.Join(root, PackFile)); err == nil || !os.IsNotExist(err) {
		entries = append(entries, scanDir(root, true))
	}

	dirEntries, namesTruncated, err := boundedDirEntries(root)
	if err != nil {
		return nil, scanError(err)
	}
	truncated := false
	for _, de := range dirEntries {
		if isVCSName(de.Name()) {
			continue // .git and friends are not packs;
			// other dot-dirs may hold packs and must
			// not hide from the index (2026-12-27)
		}
		if !de.IsDir() {
			// Plain files, and symlinks (including
			// symlinks to directories), are not packs.
			continue
		}
		if len(entries) >= maxEntries {
			// Fail closed and visibly: the remaining
			// packs are not indexed, and the index
			// says so instead of looking complete.
			truncated = true
			break
		}
		sub := filepath.Join(root, de.Name())
		if _, err := os.Lstat(filepath.Join(sub, PackFile)); os.IsNotExist(err) {
			// Replay writes one finding-*/ subdir per
			// pack under its out-dir (2026-12-20), so
			// an out-dir parent holds packs one level
			// deeper. Index those grandchildren
			// instead of reporting the parent invalid.
			if grandchildren, others, gcTruncated := packGrandchildren(sub); len(grandchildren) > 0 {
				if gcTruncated {
					entries = append(entries, redactEntry(Entry{
						Dir: sub,
						Problems: []string{
							"index truncated: directory holds too many entries to scan; remaining packs not indexed"},
					}))
				}
				// Non-pack siblings under a replay parent
				// are indexed as invalid too: an incomplete
				// finding directory must not hide just
				// because its siblings completed.
				for _, gc := range append(grandchildren, others...) {
					if len(entries) >= maxEntries {
						truncated = true
						break
					}
					entries = append(entries, scanDir(gc, false))
				}
				continue
			}
		}
		entries = append(entries, scanDir(sub, false))
	}
	if truncated {
		entries = append(entries, redactEntry(Entry{
			Dir: root,
			Problems: []string{fmt.Sprintf(
				"index truncated: more than %d pack directories; remaining packs not indexed",
				maxEntries)},
		}))
	}
	if namesTruncated {
		entries = append(entries, redactEntry(Entry{
			Dir: root,
			Problems: []string{
				"index truncated: root holds too many entries to scan; remaining packs not indexed"},
		}))
	}

	sort.SliceStable(entries, func(i, j int) bool {
		return lessEntry(entries[i], entries[j])
	})
	return entries, nil
}

// boundedDirEntries lists path in batches, stopping
// past maxScannedNames names and reporting truncation
// instead of reading a hostile directory in full
// (review 2026-12-26). Collected entries are sorted by
// name, matching os.ReadDir order for the scanned set.
func boundedDirEntries(path string) ([]os.DirEntry, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	var out []os.DirEntry
	for {
		batch, err := f.ReadDir(256)
		out = append(out, batch...)
		if len(out) > maxScannedNames {
			sort.Slice(out, func(i, j int) bool {
				return out[i].Name() < out[j].Name()
			})
			return out[:maxScannedNames], true, nil
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, false, err
		}
		if len(batch) == 0 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name() < out[j].Name()
	})
	return out, false, nil
}

// packGrandchildren returns sub's immediate
// subdirectories split into those that contain a pack
// file and the rest, each in name order, plus whether
// the listing was truncated at maxScannedNames.
// Symlinks and dot-dirs are skipped, matching Scan's
// own rules.
func packGrandchildren(sub string) (packs, others []string, truncated bool) {
	entries, truncated, err := boundedDirEntries(sub)
	if err != nil {
		return nil, nil, false
	}
	for _, de := range entries {
		if isVCSName(de.Name()) || !de.IsDir() {
			continue
		}
		gc := filepath.Join(sub, de.Name())
		if _, err := os.Lstat(filepath.Join(gc, PackFile)); err == nil {
			packs = append(packs, gc)
		} else {
			others = append(others, gc)
		}
	}
	return packs, others, truncated
}

// lessEntry is the canonical entry order: Dir first, then
// every remaining field, so ordering is total and
// deterministic even when redaction makes two directories
// collide.
func lessEntry(a, b Entry) bool {
	pairs := [][2]string{
		{a.Dir, b.Dir}, {a.Title, b.Title},
		{a.Severity, b.Severity}, {a.OWASP, b.OWASP},
		{a.CWE, b.CWE}, {a.Owner, b.Owner},
		{a.AccessedAs, b.AccessedAs},
		{a.MarkerSHA256, b.MarkerSHA256},
		{a.Verdict, b.Verdict}, {a.Rule, b.Rule},
		{a.GeneratedAt, b.GeneratedAt},
		{strings.Join(a.Problems, "\x00"), strings.Join(b.Problems, "\x00")},
	}
	for _, pair := range pairs {
		if pair[0] != pair[1] {
			return pair[0] < pair[1]
		}
	}
	if a.ReproductionRuns != b.ReproductionRuns {
		return a.ReproductionRuns < b.ReproductionRuns
	}
	if a.RunTimestamps != b.RunTimestamps {
		return a.RunTimestamps < b.RunTimestamps
	}
	if a.SignedFilePresent != b.SignedFilePresent {
		return !a.SignedFilePresent && b.SignedFilePresent
	}
	if a.ManifestPresent != b.ManifestPresent {
		return !a.ManifestPresent && b.ManifestPresent
	}
	if a.IntegrityVerified != b.IntegrityVerified {
		return !a.IntegrityVerified && b.IntegrityVerified
	}
	return !a.Valid && b.Valid
}

// redactedError carries a redacted message while keeping
// the underlying error reachable via errors.Is/As.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func scanError(err error) error {
	cleaned, _ := cleanField(err.Error(), maxDirBytes, true, false)
	return &redactedError{msg: "evidence index: " + cleaned, err: err}
}

// scanDir indexes a single pack directory. It never
// fails: every problem becomes an invalid entry. The
// contract bar runs first; then, when the pack carries
// a manifest, the packverify integrity bar runs too
// and its problems merge in (minus the contract
// problems VerifyDir repeats, which the contract bar
// already reported in its own wording).
func scanDir(dir string, isRoot bool) Entry {
	if !isRoot {
		// Symlinked subdirectories are skipped at
		// listing time; one swapped in between the
		// listing and here must not be followed into
		// an outside pack either (lane H 2026-12-23).
		// The root itself may be a symlink: that is
		// the caller's explicit choice.
		if info, err := os.Lstat(dir); err == nil &&
			info.Mode()&os.ModeSymlink != 0 {
			return redactEntry(Entry{
				Dir: dir,
				// Beside only: probing inside would
				// follow the symlink just refused.
				SignedFilePresent: signatureFilePresent(dir, false),
				Problems:          []string{"pack directory is a symlink; not followed"},
			})
		}
	}
	entry := scanDirContract(dir)
	entry.SignedFilePresent = signatureFilePresent(dir, true)
	// Case-variant artefacts (review 2026-12-26): a
	// manifest renamed to MANIFEST.JSON evaded the
	// integrity bar and indexed as a legacy pack,
	// Valid=yes, indistinguishable in verdict from a
	// pack that never had a manifest — on a
	// case-insensitive filesystem it IS the manifest.
	// A case-variant signature inside the pack likewise
	// went unrecorded. Both are looked for in one
	// bounded anchored listing.
	manifestVariant, sigVariant, namesTooMany := caseVariantArtefacts(dir, isRoot)
	if sigVariant {
		entry.SignedFilePresent = true
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); err != nil {
		if os.IsNotExist(err) && manifestVariant {
			entry.ManifestPresent = true
			entry.Problems = append(entry.Problems,
				"manifest present only in a case-variant spelling; integrity not verified")
			entry.Valid = false
			entry.Problems = normaliseProblems(entry.Problems)
			return entry
		}
		if os.IsNotExist(err) && namesTooMany {
			entry.ManifestPresent = true
			entry.Problems = append(entry.Problems,
				"pack directory holds too many entries to inspect; integrity not verified")
			entry.Valid = false
			entry.Problems = normaliseProblems(entry.Problems)
			return entry
		}
		if !os.IsNotExist(err) {
			// Fail closed as present-but-unverified:
			// claiming "no manifest" would be as
			// unfounded as claiming verified.
			entry.ManifestPresent = true
			entry.Problems = append(entry.Problems,
				fmt.Sprintf("cannot inspect %s; integrity not verified", packverify.ManifestFile))
			entry.Valid = false
			entry.Problems = normaliseProblems(entry.Problems)
		}
		return entry
	}
	entry.ManifestPresent = true
	res := packverify.VerifyDir(dir)
	entry.IntegrityVerified = res.Valid
	merged := false
	for _, problem := range res.Problems {
		if isContractDuplicate(problem, entry.Problems) {
			continue // contract bar already reported it
		}
		entry.Problems = append(entry.Problems, "integrity: "+problem)
		merged = true
	}
	if merged || !res.Valid {
		entry.Valid = false
		if len(entry.Problems) == 0 {
			// Fail closed and visibly (wave10C): an
			// invalid verdict must always name a
			// reason in the index, never render as an
			// unexplained "no".
			entry.Problems = append(entry.Problems,
				"integrity: pack verification failed")
		}
		entry.Problems = normaliseProblems(entry.Problems)
	}
	return entry
}

// signatureFilePresent reports whether a regular
// manifest.sig.json file sits beside the pack directory
// (in its parent) or, when includeInside is set, inside
// it. Presence only: the file is never opened, read or
// verified — the index has no key, and a directory,
// symlink or FIFO wearing the name is not a signature
// file. A signature inside a sealed pack directory is
// still reported here even though packverify flags it
// as an uncovered file: both facts belong in the index.
func signatureFilePresent(dir string, includeInside bool) bool {
	candidates := []string{
		filepath.Join(filepath.Dir(dir), packsign.SignatureFile),
	}
	if includeInside {
		candidates = append(candidates,
			filepath.Join(dir, packsign.SignatureFile))
	}
	for _, path := range candidates {
		if info, err := os.Lstat(path); err == nil &&
			info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// caseVariantArtefacts reports whether the pack
// directory holds a case-variant spelling of the
// manifest name, or a regular case-variant signature
// file, from one bounded anchored listing. tooMany
// reports the listing exceeded maxScannedNames, so a
// variant may hide past the bound. Any failure to list
// reports tooMany only when the directory exists but
// cannot be bounded; an unreadable directory already
// fails the contract bar above.
func caseVariantArtefacts(dir string, isRoot bool) (manifestVariant, sigVariant, tooMany bool) {
	if isRoot {
		// The root may be the caller's symlink; resolve
		// it once, then anchor like packverify does.
		if info, err := os.Lstat(dir); err == nil &&
			info.Mode()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return false, false, false
			}
			dir = resolved
		}
	}
	anchored, err := safefile.OpenDir(dir)
	if err != nil {
		return false, false, false
	}
	defer anchored.Close()
	names, err := anchored.NamesLimit(maxScannedNames)
	if err != nil {
		// NamesLimit returns the first names alongside
		// ErrTooManyEntries; still scan what was read.
		tooMany = true
	}
	for _, name := range names {
		switch {
		case name != packverify.ManifestFile &&
			strings.EqualFold(name, packverify.ManifestFile):
			manifestVariant = true
		case name != packsign.SignatureFile &&
			strings.EqualFold(name, packsign.SignatureFile):
			if info, err := anchored.StatEntry(name); err == nil &&
				info.Mode().IsRegular() {
				sigVariant = true
			}
		}
	}
	return manifestVariant, sigVariant, tooMany
}

// isContractDuplicate reports whether a VerifyDir
// problem is the contract bar's own finding repeated
// with VerifyDir's "evidence-pack.json: " prefix, in
// which case scanDirContract already reported it.
// Wave10C (2026-12-22): the previous check dropped
// *every* problem with that prefix, so an integrity
// problem that merely begins with it (an uncovered
// file named "evidence-pack.json: evil") was silently
// swallowed and the tamper reason never reached the
// index. Only an exact repeat of a problem the
// contract bar produced is a duplicate: Validate
// problems verbatim, and the parse error inside
// "cannot parse evidence-pack.json: <err>".
func isContractDuplicate(problem string, contractProblems []string) bool {
	rest, ok := strings.CutPrefix(problem, PackFile+": ")
	if !ok {
		return false
	}
	for _, p := range contractProblems {
		if p == rest || strings.HasSuffix(p, PackFile+": "+rest) {
			return true
		}
	}
	return false
}

// scanDirContract is the proof-contract half of scanDir.
func scanDirContract(dir string) Entry {
	entry := Entry{Dir: dir, Problems: []string{}}

	packPath := filepath.Join(dir, PackFile)
	info, err := os.Lstat(packPath)
	if err != nil {
		if os.IsNotExist(err) {
			entry.Problems = append(entry.Problems,
				fmt.Sprintf("missing %s", PackFile))
		} else {
			entry.Problems = append(entry.Problems,
				fmt.Sprintf("cannot read %s: %v", PackFile, err))
		}
		return redactEntry(entry)
	}
	// Never follow a symlinked pack file out of the tree,
	// and never block on a FIFO/device: only a regular
	// file is a pack.
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("%s is not a regular file", PackFile))
		return redactEntry(entry)
	}
	if info.Size() > maxPackBytes {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("%s too large: %d bytes exceeds %d byte cap", PackFile, info.Size(), maxPackBytes))
		return redactEntry(entry)
	}
	// safefile, not os.Open (wave 2D 2026-12-22): a pack
	// file swapped for a symlink or FIFO between the
	// Lstat above and here must be refused, not followed
	// or blocked on, before the SameFile check can run.
	f, err := safefile.OpenRead(packPath)
	if err != nil {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("cannot read %s: %v", PackFile, err))
		return redactEntry(entry)
	}
	// The pack file could have been swapped between Lstat
	// and Open (e.g. replaced by a symlink out of the tree):
	// only read the exact file that was checked.
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() ||
		!os.SameFile(info, opened) {
		f.Close()
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("%s changed while opening; not read", PackFile))
		return redactEntry(entry)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPackBytes+1))
	f.Close()
	if err != nil {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("cannot read %s: %v", PackFile, err))
		return redactEntry(entry)
	}
	if int64(len(data)) > maxPackBytes {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("%s too large: exceeds %d byte cap", PackFile, maxPackBytes))
		return redactEntry(entry)
	}
	// Bound JSON nesting before the strict parser recurses
	// over it: a pack is a shallow document, and a hostile
	// file must not drive unbounded recursion.
	if jsonDepthExceeded(data, maxJSONDepth) {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("cannot parse %s: JSON nesting exceeds %d levels", PackFile, maxJSONDepth))
		return redactEntry(entry)
	}

	pack, err := proofcontract.Parse(data)
	if err != nil {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("cannot parse %s: %v", PackFile, err))
		return redactEntry(entry)
	}

	entry.Title = pack.Finding.Title
	entry.Severity = pack.Finding.Severity
	entry.OWASP = pack.Finding.OWASP
	entry.CWE = pack.Finding.CWE
	entry.Owner = pack.Identities.Owner
	entry.AccessedAs = pack.Identities.AccessedAs
	entry.MarkerSHA256 = pack.Canary.MarkerSHA256
	entry.Verdict = pack.Oracle.Verdict
	entry.Rule = pack.Oracle.Rule
	entry.GeneratedAt = pack.GeneratedAt
	entry.ReproductionRuns = pack.Reproduction.Runs
	entry.RunTimestamps = len(pack.Reproduction.RunTimestamps)

	result := proofcontract.Validate(pack)
	entry.Valid = result.Valid
	entry.Problems = append(entry.Problems, result.Problems...)
	return redactEntry(entry)
}

// jsonDepthExceeded reports whether data nests objects or
// arrays deeper than max, ignoring brackets inside strings.
func jsonDepthExceeded(data []byte, max int) bool {
	depth := 0
	inString := false
	escaped := false
	for _, c := range data {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > max {
				return true
			}
		case '}', ']':
			// Clamp at zero: leading closers must not buy
			// headroom for deeper nesting later in the file
			// ("]]]…[[[…"), or the bound is bypassed by
			// exactly the hostile shape it exists for.
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// verdictRuleProblem returns the contradiction problem
// for a verdict/rule pair, or "" when they agree. The
// pair is judged on the CLEANED spellings the index
// actually renders (lane B 2026-12-25): cleanField
// strips zero-width/format characters and combining
// marks and folds fullwidth letters, so a pack with
// verdict "confirmed" and rule "access\u200b_refused"
// (or a fullwidth/combining-mark spelling, or a
// disguised verdict) rendered as confirmed /
// access_refused, Valid=yes — the exact relabelling
// the known-rule binding exists to catch, slipped past
// both proofcontract's normaliser and this package's
// manual-entry check by characters the renderer then
// removed. Judging the cleaned text closes the gap
// between what is checked and what is shown.
func verdictRuleProblem(verdict, rule string) string {
	cleanedVerdict, _ := cleanField(verdict, maxFieldBytes, true, true)
	cleanedRule, _ := cleanField(rule, maxFieldBytes, true, false)
	// Review 2026-12-26: homoglyph and styled-letter
	// spellings survive cleanField (a Cyrillic с, math
	// bold, circled letters render as the Latin word),
	// so "сonfirmed" beside access_refused — and a
	// math-bold access_refused beside confirmed —
	// rendered Valid=yes. Judge the folded spelling a
	// reader sees, for both sides of the pair.
	normalized := proofcontract.NormalizeRuleName(foldDisguised(cleanedRule))
	confirmed := foldedLetters(cleanedVerdict) == proofcontract.VerdictConfirmed
	switch {
	case confirmed && proofcontract.IsNonConfirmingRule(normalized):
		return "oracle.rule does not confirm a finding but oracle.verdict is confirmed"
	case !confirmed && proofcontract.IsConfirmingRule(normalized):
		return "oracle.rule confirms a finding but oracle.verdict is not confirmed"
	}
	return ""
}

// foldDisguised maps lookalike and styled letters to
// the Latin letters a reader sees: Cyrillic/Greek
// homoglyphs (both cases), mathematical alphanumeric
// styles (bold/italic/script/fraktur/double-struck/
// sans/monospace), circled and parenthesised letters,
// small caps and fullwidth. Everything else passes
// through, so free text folds only where it is
// visually the Latin spelling.
func foldDisguised(s string) string {
	return strings.Map(func(r rune) rune {
		if latin, ok := disguisedLookalikes[r]; ok {
			return latin
		}
		switch {
		case 'Ａ' <= r && r <= 'Ｚ':
			return 'a' + (r - 'Ａ')
		case 'ａ' <= r && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case 0x24b6 <= r && r <= 0x24cf: // circled A-Z
			return 'a' + (r - 0x24b6)
		case 0x24d0 <= r && r <= 0x24e9: // circled a-z
			return 'a' + (r - 0x24d0)
		case 0x249c <= r && r <= 0x24b5: // parenthesised a-z
			return 'a' + (r - 0x249c)
		}
		// Mathematical alphanumeric blocks: thirteen
		// 52-letter styles starting at U+1D400, each
		// A-Z then a-z (a few code points are reserved
		// holes for letters that live in Letterlike
		// Symbols; mapping a hole to its letter is
		// harmless here).
		if 0x1d400 <= r && r < 0x1d400+13*52 {
			off := (r - 0x1d400) % 52
			if off < 26 {
				return 'a' + off
			}
			return 'a' + (off - 26)
		}
		return r
	}, s)
}

var disguisedLookalikes = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'А': 'a', 'В': 'b', 'С': 'c', 'Е': 'e', 'Н': 'h',
	'К': 'k', 'М': 'm', 'О': 'o', 'Р': 'p', 'Т': 't',
	'Х': 'x', 'І': 'i', 'Ј': 'j', 'Ѕ': 's', 'Ү': 'y',
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Η': 'h', 'Ι': 'i',
	'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o', 'Ρ': 'p',
	'Τ': 't', 'Χ': 'x', 'Ζ': 'z',
	'ɑ': 'a', 'ı': 'i', 'ſ': 's', 'K': 'k', 'ϲ': 'c',
	'ᴁ': 'a', 'ᴃ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u',
	'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
}

// foldedLetters is the letters-only folded spelling:
// "confirmed!", "c.o.n.f.i.r.m.e.d" and the homoglyph
// spellings all read as the verdict they imitate,
// while "not confirmed" and "unconfirmed" stay
// distinct words.
func foldedLetters(s string) string {
	var b strings.Builder
	for _, r := range foldDisguised(strings.ToLower(s)) {
		if 'a' <= r && r <= 'z' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// redactEntry makes an entry safe to store and render:
// every text field is cleaned (invalid UTF-8, controls
// and format characters removed, padding normalised),
// secrets and raw canary markers in any spelling are
// redacted, and lengths are bounded. A marker_sha256 that
// is not a lowercase SHA-256 hash is dropped entirely
// rather than copied through. A summary field that needed
// secret redaction marks the entry invalid with a problem
// naming the field (never the value): an evidence pack
// carrying a live secret in its summary is not valid
// evidence, however the rest checks out.
func redactEntry(entry Entry) Entry {
	dirCleaned, dirSecret := cleanField(entry.Dir, maxDirBytes, false, false)
	entry.Dir = dirCleaned
	if dirSecret {
		// A pack directory named with a raw marker or secret
		// is not valid evidence either, however clean the
		// pack itself is; the name is redacted above.
		entry.Problems = append(entry.Problems,
			"directory contained a raw canary marker or secret; redacted in index")
		entry.Valid = false
	}

	fields := []struct {
		name     string
		ptr      *string
		collapse bool
	}{
		{"finding.title", &entry.Title, false},
		{"finding.severity", &entry.Severity, true},
		{"finding.owasp", &entry.OWASP, true},
		{"finding.cwe", &entry.CWE, true},
		{"identities.owner", &entry.Owner, true},
		{"identities.accessed_as", &entry.AccessedAs, true},
		{"oracle.verdict", &entry.Verdict, true},
		{"oracle.rule", &entry.Rule, false},
		{"generated_at", &entry.GeneratedAt, true},
	}
	var secretFields []string
	for _, f := range fields {
		cleaned, secret := cleanField(*f.ptr, maxFieldBytes, true, f.collapse)
		*f.ptr = cleaned
		if secret {
			secretFields = append(secretFields, f.name)
		}
	}
	if entry.MarkerSHA256 != "" && !isHash(entry.MarkerSHA256) {
		// Dropped, never copied through — and invalid,
		// matching Markdown's manual-entry rule, even if
		// validation upstream somehow let it pass.
		entry.MarkerSHA256 = ""
		entry.Problems = append(entry.Problems,
			"marker_sha256 is not a SHA-256 hash")
		entry.Valid = false
	}
	if len(secretFields) > 0 {
		entry.Problems = append(entry.Problems, fmt.Sprintf(
			"%s contained a raw canary marker or secret; redacted in index",
			strings.Join(secretFields, ", ")))
		entry.Valid = false
	}
	// Verdict/rule contradiction on the cleaned
	// spellings (see verdictRuleProblem), unless the
	// contract bar already named the same contradiction
	// in its own wording for the exact spelling.
	if problem := verdictRuleProblem(entry.Verdict, entry.Rule); problem != "" {
		already := false
		for _, p := range entry.Problems {
			if strings.Contains(p, "does not confirm a finding") ||
				strings.Contains(p, "confirms a finding but") {
				already = true
				break
			}
		}
		if !already {
			entry.Problems = append(entry.Problems, problem)
			entry.Valid = false
		}
	}
	entry.Problems = normaliseProblems(entry.Problems)
	if len(entry.Problems) > 0 {
		entry.Valid = false
	}
	return entry
}

// normaliseProblems cleans, deduplicates, sorts and caps
// a problem list, so it is deterministic and bounded
// however many problems a pack produced.
func normaliseProblems(problems []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range problems {
		cleaned, _ := cleanField(p, maxFieldBytes, true, false)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	sort.Strings(out)
	if len(out) > maxProblems {
		total := len(out)
		out = append(out[:maxProblems-1], fmt.Sprintf(
			"problems truncated: %d total, showing first %d", total, maxProblems-1))
		sort.Strings(out)
	}
	return out
}

func isHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// cleanField normalises one text field for storage: the
// input examined for secrets is bounded, invalid UTF-8
// is replaced, whitespace becomes single spaces (or is
// collapsed entirely when collapse is set), control and
// format characters (zero-width, bidi overrides, BOM)
// are removed so they can neither spoof the index nor
// split a marker past the redactor, secrets are redacted,
// and the result is truncated to maxBytes with a visible
// marker. The second result reports whether secret
// redaction changed the text.
func cleanField(s string, maxBytes int, trim, collapse bool) (string, bool) {
	truncatedInput := false
	if len(s) > maxRedactBytes {
		s = truncateBytes(s, maxRedactBytes)
		truncatedInput = true
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = unescapeLiteralEscapes(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case '！' <= r && r <= '～':
			// Fullwidth ASCII folds to ASCII, so a
			// fullwidth-spelled marker or secret is
			// seen by the redactor like any other.
			return r - '！' + '!'
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) ||
			invisibleFillerRune(r):
			// Combining marks are removed too: b+U+0301+0…
			// would otherwise split a marker past the
			// redactor with its hex body readable. A
			// decomposed accent in a title loses the
			// accent, never the letter.
			return -1
		}
		return r
	}, s)
	s, secret := redactSecrets(s, truncatedInput)
	if collapse {
		s = strings.Join(strings.Fields(s), " ")
	} else if trim {
		s = strings.TrimSpace(s)
	}
	if truncatedInput && !strings.HasSuffix(s, "[truncated]") {
		s += " [truncated]"
	}
	return capField(s, maxBytes), secret
}

// invisibleFillerRune reports blank-rendering fillers that
// are neither control nor format characters (Hangul/Braille
// fillers). Left in, one splits a marker past the redactor
// ("b0la<U+3164>-canary-…") with its hex body readable —
// the same set canary refuses in registry labels.
func invisibleFillerRune(r rune) bool {
	switch r {
	case 0x115f, 0x1160, 0x2800, 0x3164, 0xffa0:
		return true
	}
	return false
}

// truncateBytes cuts s to at most n bytes without
// splitting a UTF-8 sequence.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// capField bounds s to maxBytes, marking truncation
// visibly instead of cutting silently.
func capField(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "…[truncated]"
	return truncateBytes(s, maxBytes-len(suffix)) + suffix
}

var literalEscapeRe = regexp.MustCompile(
	`\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})|\\([nrt])`)

// unescapeLiteralEscapes decodes literal escape sequences
// (\u200b, \x62, \n) of the kind %q-quoted problem text
// and JSON strings carry. Without this, a marker split by
// an escaped zero-width character — b0la\\u200b-canary-…
// in a quoted identity — would sail past the redactor
// with its hex body readable. Decoded control/format
// characters are then removed by the caller's cleaning,
// and a decoded marker is redacted like any other.
func unescapeLiteralEscapes(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	return literalEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := literalEscapeRe.FindStringSubmatch(m)
		for _, hexPart := range parts[1:4] {
			if hexPart == "" {
				continue
			}
			var n int
			fmt.Sscanf(hexPart, "%x", &n)
			if n > unicode.MaxRune || (0xD800 <= n && n <= 0xDFFF) {
				return "\uFFFD"
			}
			return string(rune(n))
		}
		switch parts[4] {
		case "n":
			return "\n"
		case "r":
			return "\r"
		default:
			return "\t"
		}
	})
}

// Redaction patterns. All are RE2 (linear time) and are
// applied to bounded input, so a hostile field cannot
// make redaction itself the denial of service.
var (
	// Raw marker in any case, with separator variants
	// between the prefix parts and inside the hex body.
	// Lane H (2026-12-23): the separator class covers
	// every punctuation a field or directory name can
	// carry (b0la+canary-…, b0la#canary-… previously
	// indexed raw and valid), and the prefix letters
	// accept Cyrillic/Greek confusables (b0la-c\u0430nary-…)
	// whose hex body is just as readable.
	// Confusable classes widened (review 2026-12-26,
	// mirrors packverify): I/1 for l, ϲ for c, Ь for
	// b, ո for n, г for r, ү for y.
	// The separator is any run of non-letter/non-digit
	// characters (review 2026-12-28): the previous
	// punctuation list missed * ! , ? & ( ) [ ] { } < >
	// ' " ` $ ^, so b0la*canary*<hex> indexed raw.
	markerRe = regexp.MustCompile(
		`(?i)[b\x{042c}][0o\x{043e}\x{03bf}][lI1|][a\x{0430}\x{03b1}\x{0251}]` +
			`[^\p{L}\p{N}]+` +
			`[c\x{03f2}][a\x{0430}\x{03b1}\x{0251}][n\x{0578}][a\x{0430}\x{03b1}\x{0251}][r\x{0433}][y\x{0443}\x{03b3}\x{04af}]` +
			`[^\p{L}\p{N}]+` +
			`(?:[0-9a-f][^\p{L}\p{N}]?){31}[0-9a-f]`)
	encodedMarkerRe = regexp.MustCompile(encodedMarkerPattern())

	cookieRe = regexp.MustCompile(
		`(?i)\b(set-cookie|cookie)(\s*:\s*)[^\s;]+(?:\s*;\s*[^\s;=]+=[^;\s]*)*`)
	// The scheme word must be consumed with the credential:
	// "Authorization: Token <secret>" otherwise redacts only
	// the word Token and leaves the secret standing.
	authHeaderRe = regexp.MustCompile(
		`(?i)\b(authorization)(\s*[:=]\s*)(?:(bearer|basic|token|apikey|api-key|digest|hmac|negotiate|ntlm|aws4-hmac-sha256)\s+)?[^\s,;]+(?:\s*,\s*[a-z][a-z0-9_-]*=(?:"[^"]*"|[^\s,;]+))*`)
	bearerRe = regexp.MustCompile(
		`(?i)\b(bearer|basic)(\s+[\"']?)([A-Za-z0-9._~+/=:-]{4,})`)
	userinfoRe = regexp.MustCompile(
		`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	encodedUserinfoRe = regexp.MustCompile(
		`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+%40`)
	schemeRelativeUserinfoRe = regexp.MustCompile(
		`(//)[^/\s@:]+:[^/\s@]+@`)
	// A credential word as the last component of a prefixed
	// name (oauth_token, csrf_token, webhook_secret,
	// encryption_key) is the same secret; the separator may
	// be percent-encoded too (%26token%3d…). A credential
	// word as a mere prefix (token_count) stays readable:
	// the name must end at the credential word.
	querySecretRe = regexp.MustCompile(
		`(?i)((?:[?&#;]|%26|%3f|%23)(?:access_token|refresh_token|id_token|api[_-]?key|apikey|` +
			`client[_-]?secret|private[_-]?key|authorization|password|passwd|pwd|` +
			`token|secret|auth|jsessionid|phpsessid|asp\.net_sessionid|` +
			`connect\.sid|sessionid|session|cookie|signature|sig|key|hmac|` +
			`(?:[a-z0-9]+[_-])+(?:token|secret|key|cookie|hmac|password|passwd|pwd|session|auth|signature))` +
			`(?:=|%3d))[^&\s#;]*`)
	// Standalone signature/sig/auth/key assignments are
	// the same secret as their prefixed forms (lane B
	// 2026-12-25: packverify's copy learned this in
	// lane H, this copy did not, so signature=<value>
	// in a title indexed raw and valid). \b keeps
	// monkey=/keyboard=/token_count= readable.
	// Review 2026-12-26 (mirrors packverify): digit
	// suffixes (password2=) and camelCase prefixes
	// (myPassword=, oauthToken=) echoed raw and valid.
	// Suffix/credential parity (review 2026-12-30):
	// password_hash=/token_value=/otp_code= and
	// credential/csrf/passphrase labels indexed raw
	// and Valid; suffixes are an allowlist so
	// token_count/password_policy stay vocabulary.
	assignRe = regexp.MustCompile(
		`(?i)\b(password|passwd|pwd|passphrase|passcode|api[_-]?key|apikey|access[_-]?token|` +
			`refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|` +
			`private[_-]?key|secret[_-]?key|jsessionid|phpsessid|` +
			`session[_-]?id|token|secret|session|cookie|hmac|signature|sig|auth|key|` +
			`credentials?|csrf|xsrf|otp|totp|recovery[_-]?code|backup[_-]?code|` +
			`database[_-]?url|connection[_-]?string|dsn|` +
			`(?:[a-z][a-z0-9]*[_-])+(?:token|secret|key|cookie|hmac|password|passwd|pwd|session|csrf|xsrf|credentials?|passphrase|passcode|auth|signature)|` +
			// No-separator prefixed names (DBPASSWORD=,
			// mypassword=) are the same secret
			// (review 2026-12-28).
			`[a-z][a-z0-9]*(?:password|passwd|token|secret|apikey))` +
			`(?:[_-](?:hash|value|code))*(?:[_-]?[0-9]+)?` +
			// :=, => and HTML-entity = are assignment
			// spellings too; redacting only the first
			// punctuation left the value standing.
			`(\s*["']?\s*(?::=|=>|:|=|%3d|&#0*61;?|&#x0*3d;?)\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;})"']+)` +
			`|(?-i:(\b[A-Za-z][a-zA-Z0-9]*?(?:Password|Passwd|Passphrase|Passcode|Token|Secret|APIKey|ApiKey|Auth|Cookie|Session|Signature|Hmac|Key|Credential|Credentials)(?:Value|Hash|Code)?(?:[_-]?[0-9]+)?))` +
			`(\s*["']?\s*(?::=|=>|:|=|%3d|&#0*61;?|&#x0*3d;?)\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;})"']+)`)
	passwordIsRe = regexp.MustCompile(
		`(?i)\b(password|passwd|pwd|passphrase|passcode)(\s+is\s+)[^\s,;]+`)
	jwtRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,2}`)
	knownTokenRe = regexp.MustCompile(
		`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|` +
			`glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|` +
			`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}|` +
			`sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{32,}|` +
			`sk_(?:live|test)_[A-Za-z0-9]{16,}|xapp-[A-Za-z0-9-]{10,}|` +
			`rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|` +
			`npm_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|` +
			`hf_[A-Za-z0-9]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{16,}|` +
			`xai-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|` +
			`shpat_[a-f0-9]{32}|sq0(?:atp|csp)-[A-Za-z0-9_-]{16,})\b`)
	// Webhook URLs carry the credential in the path
	// (review 2026-12-26): no assignment, no known-token
	// prefix, so a Slack/Discord webhook in a title
	// indexed raw and valid.
	webhookRe = regexp.MustCompile(
		`(?i)(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/|discord(?:app)?\.com/api/webhooks/[0-9]+/|api\.telegram\.org/bot[0-9]+:)[A-Za-z0-9_-]+`)
	// A PEM private-key block: header, any header lines
	// and base64 body lines, and the END line. Redacting
	// only the header would leave the key body readable.
	pemRe = regexp.MustCompile(
		`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----` +
			`(?:(?:\s+(?:[A-Za-z0-9+/=]{16,}|[A-Za-z][A-Za-z-]*:\s*[^\s]+))+` +
			`(?:\s+[A-Za-z0-9+/=]{4,})?` +
			`(?:\s+-----END [A-Z ]*PRIVATE KEY-----)?` +
			`|\s+-----END [A-Z ]*PRIVATE KEY-----)?`)
	tokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
	// Separator-chunked encodings of a whole marker:
	// hex bytes (62:30:6c:… / 62 30 6c …) and base64 in
	// space-separated groups. Candidates are only
	// redacted when they actually decode to a marker.
	// Separator-chunked hex bytes with any separator a
	// field can carry, 0x-prefixed bytes included
	// (lane H 2026-12-23): 62_30_6c…, 62.30.6c… and
	// 0x62,0x30,… previously indexed raw. Candidates
	// are only redacted when they decode to a marker.
	hexBytesRe = regexp.MustCompile(
		`\b(?:0[xX])?[0-9a-fA-F]{2}(?:[-: ._/,]+(?:0[xX])?[0-9a-fA-F]{2}){43,}\b`)
	// A run of space-separated token chunks: base64/hex of
	// a marker wrapped at any width (4, 16, 32…), possibly
	// preceded by ordinary long words. redactChunkedEncoded
	// tries contiguous chunk subsequences, so prose before
	// the encoding cannot swallow it.
	chunkedRunRe    = regexp.MustCompile(`(?:[A-Za-z0-9+/=_-]{4,} )+[A-Za-z0-9+/=_-]{2,}`)
	chunkRe         = regexp.MustCompile(`[A-Za-z0-9+/=_-]+`)
	hexBytesStripRe = regexp.MustCompile(`(?i)0x|[-: ._/,]+`)
	// Dot-chunked base64/hex of a marker, wrapped at any
	// width (lane H 2026-12-23).
	dotChunkedRunRe = regexp.MustCompile(
		`(?:[A-Za-z0-9+/=_-]{4,}\.)+[A-Za-z0-9+/=_-]{2,}`)
	// password-<value> / token-<value> names and fields
	// (lane H 2026-12-23): no [=:] separator, so the
	// assignment patterns never saw them. Prose
	// compounds are excluded in redactSecrets.
	dashSecretRe = regexp.MustCompile(
		`(?i)\b(password|passwd|pwd|secret|token|api[-_]?key|signature|sig|auth|key)([-_+.~])([A-Za-z0-9][^\s,;]{3,})`)
	// CLI flag form (review 2026-12-28): --password <value>
	// has no [=:] separator, so the assignment patterns
	// never saw it. A following -word is a different flag
	// name (--token-count, --password-policy), not a
	// value, because the name must end at whitespace or =.
	flagSecretRe = regexp.MustCompile(
		`(?i)(--(?:password|passwd|pwd|passphrase|passcode|token|secret|api[-_]?key|auth|signature|sig|cookie|session|key|csrf|xsrf|credentials?)(?:\s+|=))[^\s,;]+`)

	// End-of-input fragments, applied only when the input
	// was cut for bounded redaction: a secret straddling
	// the cut must not survive as a readable fragment.
	partialMarkerEndRe = regexp.MustCompile(
		`(?i)[b\x{042c}]0la(?:[^\p{L}\p{N}]+canary(?:[^\p{L}\p{N}]+[0-9a-f]{0,31})?)?$`)
	partialUserinfoEndRe = regexp.MustCompile(
		`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]*:[^/\s@]*$`)
	partialEncodedEndRe = regexp.MustCompile(
		`(?:%[0-9a-fA-F]{2}){4,}$|(?:&#\d+;){4,}$`)
)

// encodedMarkerPattern matches the marker with any
// characters percent-encoded (singly, doubly or triply)
// and/or written as HTML numeric entities (with or
// without the semicolon, singly or doubly &-escaped),
// mixed freely: b0la%2dcanary-&#48;…, %62%30%6c…,
// &#98;&#48;&#108;…, &amp;#98;….
func encodedMarkerPattern() string {
	var b strings.Builder
	b.WriteString("(?i)")
	percentAll := func(s string) string {
		var out strings.Builder
		for i := 0; i < len(s); i++ {
			fmt.Fprintf(&out, "%%%02x", s[i])
		}
		return out.String()
	}
	for _, c := range canary.MarkerPrefix {
		// Selective re-encoding (%62 -> %2562 -> %252562)
		// and full-byte re-encoding (%62 -> %25%36%32 ->
		// %25%32%35%25%33%36%25%33%32) both occur.
		single := fmt.Sprintf("%%%02x", c)
		fmt.Fprintf(&b, "(?:%s|%s|%%25%02x|%%2525%02x|%s|%s|"+
			"&(?:amp;){0,2}#0*%d;?|&(?:amp;){0,2}#[xX]0*%x;?)",
			regexp.QuoteMeta(string(c)), single, c, c,
			percentAll(single), percentAll(percentAll(single)), c, c)
	}
	// One hex character, literal or encoded as above
	// ('0'-'9' = %30-%39 / &#48;-&#57;, 'A'-'F' =
	// %41-%46 / &#65;-&#70;, 'a'-'f' = %61-%66 /
	// &#97;-&#102;).
	b.WriteString(`(?:[0-9a-f]` +
		`|%3[0-9]|%[46][1-6]|%253[0-9]|%25[46][1-6]` +
		`|%25253[0-9]|%2525[46][1-6]` +
		`|%25%3[346]%3[0-9]|%25%32%35%25%33%3[346]%25%33%3[0-9]` +
		`|&(?:amp;){0,2}#0*(?:4[8-9]|5[0-7]|6[5-9]|70|9[7-9]|10[0-2]);?` +
		`|&(?:amp;){0,2}#[xX]0*(?:3[0-9]|4[1-6]|6[1-6]);?){32}`)
	return b.String()
}

// markerHashForm renders a recovered raw marker in the
// only form allowed to travel: its SHA-256 hash.
func markerHashForm(marker string) string {
	return "canary-sha256:" + canary.Hash(strings.ToLower(marker))
}

// markerHexTail returns the marker's 32 hex characters
// from the tail of a matched spelling, whatever
// separators or confusable letters the prefix used
// (lane H 2026-12-23: searching the match for the
// literal "canary" fails on a confusable spelling).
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

// redactSecrets replaces raw canary markers (every
// spelling above, plus base64/hex encodings of the whole
// marker) and ordinary secrets/tokens with redacted
// placeholders. It reports whether anything changed.
// knownTokenPrefixes are the literal starts of every
// knownTokenRe alternative (lane X guard).
var knownTokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"glpat-", "xox", "AKIA", "ASIA", "ABIA", "ACCA",
	"AIza", "sk-", "rk_", "whsec_", "npm_", "SG.",
	"hf_", "GOCSPX-", "ya29.", "xai-", "pypi-", "sk_live_",
	"sk_test_", "xapp-",
	"dop_v1_", "shpat_", "sq0",
}

func containsAnySubstring(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// redactDisguisedSecrets redacts credential assignments
// whose name is spelled with homoglyph or styled letters
// (review 2026-12-28): pаssword=<value> with a Cyrillic а
// rendered raw and Valid, because every assignment
// pattern spells the name in Latin. The patterns are run
// over the folded spelling a reader sees (foldDisguised,
// rune-for-rune), and any match whose original span
// differs from its folded form — i.e. it really was
// disguised — is replaced whole. Plain matches are left
// to the ordinary passes, which preserve the name.
// Legitimate non-Latin prose with no credential pattern
// in its folded form passes through untouched.
func redactDisguisedSecrets(s string) string {
	nonASCII := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			nonASCII = true
			break
		}
	}
	if !nonASCII {
		return s
	}
	folded := foldDisguised(s)
	if folded == s {
		return s
	}
	// Rune-index to byte-offset maps for both spellings;
	// foldDisguised maps rune to rune, so rune indices
	// line up even where byte lengths differ.
	origOff := make([]int, 0, len(s)+1)
	for i := range s {
		origOff = append(origOff, i)
	}
	origOff = append(origOff, len(s))
	foldRune := make(map[int]int, len(folded)+1)
	runeIdx := 0
	for i := range folded {
		foldRune[i] = runeIdx
		runeIdx++
	}
	foldRune[len(folded)] = runeIdx
	if runeIdx+1 != len(origOff) {
		return s // cannot align; ordinary passes still run
	}
	type span struct{ start, end int }
	var spans []span
	for _, re := range []*regexp.Regexp{
		cookieRe, authHeaderRe, bearerRe, querySecretRe,
		assignRe, flagSecretRe, dashSecretRe, passwordIsRe,
	} {
		for _, loc := range re.FindAllStringIndex(folded, -1) {
			startRune, okStart := foldRune[loc[0]]
			endRune, okEnd := foldRune[loc[1]]
			if !okStart || !okEnd {
				continue
			}
			start, end := origOff[startRune], origOff[endRune]
			if s[start:end] == folded[loc[0]:loc[1]] {
				continue
			}
			spans = append(spans, span{start, end})
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	var b strings.Builder
	pos := 0
	for _, sp := range spans {
		if sp.start < pos {
			continue // overlapped by an earlier span
		}
		b.WriteString(s[pos:sp.start])
		b.WriteString("[redacted]")
		pos = sp.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

func redactSecrets(s string, truncatedInput bool) (string, bool) {
	orig := s
	s = redactDisguisedSecrets(s)

	// Lane X (2026-12-25, test speed): necessary-
	// character guards. Each pattern below needs the
	// punctuation or literal tested for, so skipping it
	// when the guard fails cannot change the result; it
	// only avoids running ~20 case-insensitive NFAs
	// over a 256 KiB field of one repeated letter.
	if strings.Contains(s, ":") {
		s = cookieRe.ReplaceAllString(s, "$1$2[redacted]")
	}
	if strings.ContainsAny(s, ":=") {
		s = authHeaderRe.ReplaceAllString(s, "$1$2$3 [redacted]")
	}
	if strings.ContainsAny(s, " \t\n\f\r") {
		s = bearerRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := bearerRe.FindStringSubmatch(m)
			// Prose like "bearer token" or "basic
			// authentication" names the scheme, not a
			// credential; leave it readable.
			switch strings.ToLower(parts[3]) {
			case "token", "tokens", "auth", "authentication",
				"authorization", "scheme", "header", "headers",
				"credential", "credentials":
				return m
			}
			return parts[1] + parts[2] + "[redacted]"
		})
	}
	if strings.Contains(s, "://") {
		s = userinfoRe.ReplaceAllString(s, "$1[redacted]@")
		s = encodedUserinfoRe.ReplaceAllString(s, "$1[redacted]@")
	}
	if strings.Contains(s, "//") {
		s = schemeRelativeUserinfoRe.ReplaceAllString(s, "$1[redacted]@")
	}
	if strings.ContainsAny(s, "?&#;%") {
		s = querySecretRe.ReplaceAllString(s, "$1[redacted]")
	}
	if strings.ContainsAny(s, ":=%&") {
		s = assignRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := assignRe.FindStringSubmatch(m)
			if parts[1] != "" {
				return parts[1] + parts[2] + "[redacted]"
			}
			return parts[3] + parts[4] + "[redacted]"
		})
	}
	if strings.Contains(s, "--") {
		s = flagSecretRe.ReplaceAllString(s, "$1[redacted]")
	}
	if strings.ContainsAny(s, "-_+.~") {
		s = dashSecretRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := dashSecretRe.FindStringSubmatch(m)
			value := strings.ToLower(parts[3])
			for _, word := range []string{
				"reset", "policy", "manager", "field", "input",
				"hash", "strength", "expired", "change",
				"recovery", "less", "based", "protected",
				"count", "key", "token", "secret", "auth",
				"header", "file", "name", "value", "bearing",
				"rotation", "verification", "verify", "check",
				"signature", "sig",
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
	}
	if strings.ContainsAny(s, " \t\n\f\r") {
		s = passwordIsRe.ReplaceAllString(s, "$1$2[redacted]")
	}
	if strings.Contains(s, "eyJ") {
		s = jwtRe.ReplaceAllString(s, "[redacted]")
	}
	// Every known-token alternative starts with one of
	// these literal prefixes.
	if containsAnySubstring(s, knownTokenPrefixes) {
		s = knownTokenRe.ReplaceAllString(s, "[redacted]")
	}
	if strings.Contains(s, "hooks.slack.com") ||
		strings.Contains(s, "discord") ||
		strings.Contains(s, "api.telegram.org") {
		s = webhookRe.ReplaceAllString(s, "[redacted]")
	}
	if strings.Contains(strings.ToLower(s), "-----begin") {
		s = pemRe.ReplaceAllString(s, "[redacted]")
	}

	// markerRe needs its opening letter (b or the
	// Cyrillic confusable); encodedMarkerRe needs %/&
	// encoding or the literal b0la prefix.
	if strings.ContainsAny(s, "bB\u042c\u044c") {
		s = markerRe.ReplaceAllStringFunc(s, func(m string) string {
			return markerHashForm(canary.MarkerPrefix + markerHexTail(m))
		})
	}
	if strings.ContainsAny(s, "%&") ||
		strings.Contains(strings.ToLower(s), "b0la") {
		s = encodedMarkerRe.ReplaceAllStringFunc(s, func(m string) string {
			// Peel mixed percent/entity layers; a match that
			// does not decode to a valid marker still fails
			// closed rather than travelling as-is.
			decoded := m
			for i := 0; i < 4; i++ {
				next := html.UnescapeString(decoded)
				if strings.Contains(next, "%") {
					unescaped, err := url.PathUnescape(next)
					if err != nil {
						return "[redacted]"
					}
					next = unescaped
				}
				if next == decoded {
					break
				}
				decoded = next
			}
			if canary.Valid(strings.ToLower(decoded)) {
				return markerHashForm(decoded)
			}
			return "[redacted]"
		})
	}
	if strings.ContainsAny(s, "-: ._/,") {
		s = hexBytesRe.ReplaceAllStringFunc(s, func(m string) string {
			joined := hexBytesStripRe.ReplaceAllString(m, "")
			if redacted := redactEncodedToken(joined); redacted != joined {
				return redacted
			}
			return m
		})
	}
	if strings.Contains(s, " ") {
		s = redactChunkedEncoded(s)
	}
	if strings.Contains(s, ".") {
		s = redactDotChunkedEncoded(s)
	}
	s = tokenRe.ReplaceAllStringFunc(s, redactEncodedToken)

	if truncatedInput {
		if strings.Contains(strings.ToLower(s), "b0la") ||
			strings.Contains(s, "\u042c0la") || strings.Contains(s, "\u044c0la") {
			s = partialMarkerEndRe.ReplaceAllString(s, "[redacted]")
		}
		if strings.Contains(s, "://") {
			s = partialUserinfoEndRe.ReplaceAllString(s, "$1[redacted]")
		}
		if strings.ContainsAny(s, "%&") {
			s = partialEncodedEndRe.ReplaceAllString(s, "[redacted]")
		}
	}
	return s, s != orig
}

// chunkedMarkerFragments are substrings every base64 or
// hex encoding of a canary marker must contain, whatever
// the alignment or separator spelling: the encodings of
// "canary" at the three base64 alignments, and its hex.
// They prefilter chunked runs so ordinary prose is never
// decode-checked subsequence by subsequence (a repeated-
// word field would otherwise be quadratic work).
var chunkedMarkerFragments = []string{
	"Y2FuYXJ5", "NhbmFye", "jYW5hcn", "63616e617279",
}

// redactChunkedEncoded redacts a space-chunked base64 or
// hex encoding of a marker (wrapped at any width) inside
// a run of token chunks. Contiguous subsequences whose
// joined length could be such an encoding (40–160 chars:
// a marker is 60 base64 / 88 hex) are decode-checked;
// only a subsequence that actually decodes to a marker or
// credential is replaced, so ordinary prose runs pass
// through untouched. The fragment prefilter and the
// joined-length cap bound the work on hostile input.
func redactChunkedEncoded(s string) string {
	return redactChunkedRun(s, chunkedRunRe, " ")
}

// redactDotChunkedEncoded is redactChunkedEncoded for
// dot-separated chunks (lane H 2026-12-23).
func redactDotChunkedEncoded(s string) string {
	return redactChunkedRun(s, dotChunkedRunRe, ".")
}

func redactChunkedRun(s string, runRe *regexp.Regexp, sep string) string {
	return runRe.ReplaceAllStringFunc(s, func(m string) string {
		joinedAll := strings.ReplaceAll(m, sep, "")
		found := false
		for _, frag := range chunkedMarkerFragments {
			if strings.Contains(joinedAll, frag) ||
				strings.Contains(strings.ToLower(joinedAll), frag) {
				found = true
				break
			}
		}
		if !found {
			return m
		}
		spans := chunkRe.FindAllStringIndex(m, -1)
		var b strings.Builder
		pos := 0 // byte offset in m already written
		for start := 0; start < len(spans); start++ {
			joined := ""
			redacted := ""
			end := start
			for ; end < len(spans); end++ {
				joined += m[spans[end][0]:spans[end][1]]
				if len(joined) > 160 {
					break
				}
				if end > start && len(joined) >= 40 {
					if r := redactEncodedToken(joined); r != joined {
						redacted = r
						break
					}
				}
			}
			if redacted == "" {
				continue
			}
			b.WriteString(m[pos:spans[start][0]])
			b.WriteString(redacted)
			pos = spans[end][1]
			start = end // loop increment moves past the redacted span
		}
		b.WriteString(m[pos:])
		return b.String()
	})
}

// redactEncodedToken replaces a long token that is the
// base64 or hex encoding of text containing a raw marker
// (or a bearer credential) with the marker's hash form.
// Ordinary long tokens — hashes, identifiers — decode to
// no marker and pass through untouched. Hyphen/underscore
// chunk separators are also tried stripped (lane H
// 2026-12-23): a base64 marker joined with - or _
// previously failed to decode and indexed raw; a variant
// is only redacted when it actually decodes to a marker
// or credential, so base64url tokens that legitimately
// carry - and _ are untouched unless they decode to one.
func redactEncodedToken(token string) string {
	// Dedupe variants: a token with no - or _ produced
	// four identical copies and four identical decode
	// attempts (lane X) — on a 256 KiB token that was
	// most of redactEncodedToken's cost.
	variants := []string{token}
	for _, variant := range []string{
		strings.ReplaceAll(token, "-", ""),
		strings.ReplaceAll(token, "_", ""),
		strings.NewReplacer("-", "", "_", "").Replace(token),
	} {
		seen := false
		for _, existing := range variants {
			if variant == existing {
				seen = true
				break
			}
		}
		if !seen {
			variants = append(variants, variant)
		}
	}
	// Necessary-character guards on the decoded text
	// (lane X): markerRe starts with b/B, bearerRe
	// needs whitespace, assignRe needs : = or %. A huge
	// token decoding to NUL/0xAA bytes — the repeated-
	// letter field shape — skips three NFA scans over
	// ~192 KiB with an identical result.
	markerIn := func(decoded string) string {
		if !strings.ContainsAny(decoded, "bB\u042c\u044c") {
			return ""
		}
		return markerRe.FindString(decoded)
	}
	credentialIn := func(decoded string) bool {
		if strings.ContainsAny(decoded, " \t\n\f\r") &&
			bearerRe.MatchString(decoded) {
			return true
		}
		return strings.ContainsAny(decoded, ":=%") &&
			assignRe.MatchString(decoded)
	}
	for _, variant := range variants {
		if decoded, ok := decodeHexToken(variant); ok {
			if m := markerIn(decoded); m != "" {
				return markerHashForm(m)
			}
		}
		if decoded, ok := decodeBase64Token(variant); ok {
			if m := markerIn(decoded); m != "" {
				return markerHashForm(m)
			}
			if credentialIn(decoded) {
				return "[redacted]"
			}
		}
		if decoded, ok := decodeBase32Token(variant); ok {
			if m := markerIn(decoded); m != "" {
				return markerHashForm(m)
			}
			if credentialIn(decoded) {
				return "[redacted]"
			}
		}
	}
	return token
}

// decodeBase32Token decodes a base32 token (padded or raw).
// A whole marker is 72 base32 characters; shorter tokens
// cannot carry one, so ordinary identifiers are untouched
// unless they actually decode to a marker or credential.
func decodeBase32Token(token string) (string, bool) {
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

func decodeHexToken(token string) (string, bool) {
	// A 0x-prefixed hex encoding is still a hex encoding.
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

func decodeBase64Token(token string) (string, bool) {
	core := strings.TrimRight(token, "=")
	// A token cut mid-quantum still decodes its whole
	// quanta, which is where a marker at its head shows.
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

// validGeneratedAt mirrors proofcontract's stamp bar:
// UTC RFC 3339, canonical spelling, non-zero.
func validGeneratedAt(s string) bool {
	if !strings.HasSuffix(s, "Z") {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return false
	}
	return t.Format(time.RFC3339Nano) == s ||
		t.Format(time.RFC3339) == s
}

// Markdown renders entries as a Markdown summary: total,
// valid and invalid counts, then one table row per entry.
// Rows are rendered in the canonical entry order (see
// lessEntry) regardless of the order given, so the same
// set of entries always serialises byte-identically;
// duplicate entries are rendered, not deduplicated. An
// entry claiming Valid while carrying problems counts as
// invalid. Cell text is cleaned, redacted, bounded and
// escaped so titles or rules containing secrets, pipes or
// newlines cannot leak or break the table, and a
// marker_sha256 that is not a hash never renders.
func Markdown(entries []Entry) string {
	rows := make([]Entry, len(entries))
	copy(rows, entries)
	for i := range rows {
		// Fail closed for manually built entries too: a
		// summary field carrying a raw marker or secret
		// (redacted at render time), or a marker_sha256
		// that is not a hash, cannot count as valid just
		// because Valid was set. Entries from Scan are
		// already redacted/invalid, so this adds nothing
		// for them.
		for _, field := range []string{
			rows[i].Dir,
			rows[i].Title, rows[i].Severity, rows[i].OWASP,
			rows[i].CWE, rows[i].Owner, rows[i].AccessedAs,
			rows[i].Verdict, rows[i].Rule, rows[i].GeneratedAt,
		} {
			if _, secret := cleanField(field, maxFieldBytes, true, false); secret {
				rows[i].Problems = append(rows[i].Problems,
					"entry contained a raw canary marker or secret; redacted in index")
				break
			}
		}
		if rows[i].MarkerSHA256 != "" && !isHash(rows[i].MarkerSHA256) {
			rows[i].Problems = append(rows[i].Problems,
				"marker_sha256 is not a SHA-256 hash")
		}
		// A manually built entry whose verdict and known
		// rule contradict each other is a relabelled
		// pack (lane AY 2026-12-24), judged on the
		// cleaned spellings that will render (lane B
		// 2026-12-25, see verdictRuleProblem): Scan
		// entries already carry the problem, manual
		// ones fail closed here too. Duplicate wording
		// from Scan is deduplicated below.
		if problem := verdictRuleProblem(rows[i].Verdict, rows[i].Rule); problem != "" {
			rows[i].Problems = append(rows[i].Problems, problem)
		}
		// Negative reproduction counts are not a record
		// of anything (lane B 2026-12-25): a manual
		// entry rendered -3 runs beside Valid=yes.
		if rows[i].ReproductionRuns < 0 || rows[i].RunTimestamps < 0 {
			rows[i].Problems = append(rows[i].Problems,
				"reproduction counts must not be negative")
		}
		// Implausible manual fields fail closed too
		// (review 2026-12-26): a hand-built entry with
		// 100001 runs, timestamps that do not match the
		// run count, a severity/verdict outside the
		// contract enums, or a generated_at that is not
		// a UTC RFC 3339 stamp rendered Valid=yes beside
		// claims no real pack could carry. Empty fields
		// stay allowed: a partial manual entry is not
		// thereby a false one.
		if rows[i].ReproductionRuns > 100000 {
			rows[i].Problems = append(rows[i].Problems,
				"reproduction runs implausible (max 100000)")
		}
		if rows[i].RunTimestamps > 0 &&
			rows[i].RunTimestamps != rows[i].ReproductionRuns {
			rows[i].Problems = append(rows[i].Problems,
				"run timestamps do not match reproduction runs")
		}
		if sev := foldedLetters(rows[i].Severity); sev != "" {
			switch sev {
			case "critical", "high", "medium", "low", "info":
			default:
				rows[i].Problems = append(rows[i].Problems,
					"severity is not critical|high|medium|low|info")
			}
		}
		if verdict := foldedLetters(rows[i].Verdict); verdict != "" {
			switch verdict {
			case proofcontract.VerdictConfirmed,
				proofcontract.VerdictRefused,
				proofcontract.VerdictInconclusive:
			default:
				rows[i].Problems = append(rows[i].Problems,
					"verdict is not confirmed|refused|inconclusive")
			}
		}
		if gen := strings.TrimSpace(rows[i].GeneratedAt); gen != "" &&
			!validGeneratedAt(gen) {
			rows[i].Problems = append(rows[i].Problems,
				"generated_at is not a UTC RFC 3339 timestamp")
		}
		// IntegrityVerified without a manifest is a
		// claim with nothing behind it; never render
		// it as verified.
		if rows[i].IntegrityVerified && !rows[i].ManifestPresent {
			rows[i].Problems = append(rows[i].Problems,
				"integrity claimed verified but no manifest present")
			rows[i].IntegrityVerified = false
		}
		rows[i].Problems = normaliseProblems(rows[i].Problems)
		if len(rows[i].Problems) > 0 {
			rows[i].Valid = false
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return lessEntry(rows[i], rows[j])
	})

	valid := 0
	for _, e := range rows {
		if e.Valid {
			valid++
		}
	}

	var b strings.Builder
	b.WriteString("# Evidence pack index\n\n")
	fmt.Fprintf(&b, "- Total: %d\n", len(rows))
	fmt.Fprintf(&b, "- Valid: %d\n", valid)
	fmt.Fprintf(&b, "- Invalid: %d\n", len(rows)-valid)

	if len(rows) == 0 {
		b.WriteString("\nNo evidence packs found.\n")
		return b.String()
	}

	b.WriteString("\n| Dir | Title | Severity | OWASP | CWE | Owner | Accessed as | Verdict | Rule | Marker SHA-256 | Generated at | Reproduction runs | Run timestamps | Integrity | Signature | Valid | Problems |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, e := range rows {
		validCell := "no"
		if e.Valid {
			validCell = "yes"
		}
		markerCell := "-"
		if isHash(e.MarkerSHA256) {
			markerCell = e.MarkerSHA256
		}
		// Signed and unsigned packs never render the
		// same, and presence is never dressed up as
		// verification: the index has no key.
		signatureCell := "no signature file present"
		if e.SignedFilePresent {
			signatureCell = "signature file present (not verified — verify-pack --signature with out-of-band key)"
		}
		// Sealed and legacy packs never render the
		// same either: no manifest means the integrity
		// bar never ran, however valid the contract
		// bar found the pack.
		integrityCell := "no manifest present (integrity not verified)"
		switch {
		case e.IntegrityVerified && e.ManifestPresent:
			integrityCell = "manifest integrity verified"
		case e.ManifestPresent:
			integrityCell = "manifest present (integrity NOT verified)"
		}
		cells := []string{
			escapeCell(e.Dir), escapeCell(e.Title),
			escapeCell(e.Severity), escapeCell(e.OWASP),
			escapeCell(e.CWE), escapeCell(e.Owner),
			escapeCell(e.AccessedAs), escapeCell(e.Verdict),
			escapeCell(e.Rule), markerCell,
			escapeCell(e.GeneratedAt),
			fmt.Sprintf("%d", e.ReproductionRuns),
			fmt.Sprintf("%d", e.RunTimestamps),
			integrityCell, signatureCell, validCell,
			escapeCellCap(strings.Join(e.Problems, "; "), 4*maxFieldBytes),
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	return b.String()
}

// escapeCell makes arbitrary text safe for one Markdown
// table cell; empty text renders as "-".
func escapeCell(s string) string {
	return escapeCellCap(s, maxFieldBytes)
}

func escapeCellCap(s string, maxBytes int) string {
	// Defence in depth for manually built entries: a raw
	// canary marker or secret never reaches the rendered
	// index, and controls, tabs and bidi overrides never
	// reach the table.
	s, _ = cleanField(s, maxBytes, true, false)
	if s == "" {
		return "-"
	}
	// HTML and link syntax in a title/rule is text, not
	// markup, in the rendered index.
	replacer := strings.NewReplacer(
		"\\", "\\\\",
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"|", `\|`,
		"[", `\[`,
		"]", `\]`,
		"`", "\\`",
	)
	return replacer.Replace(s)
}

// isVCSName names tooling directories that are never
// packs. Any other dot-directory is scanned like a
// normal one: a hidden pack must not hide.
func isVCSName(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__":
		return true
	}
	return false
}
