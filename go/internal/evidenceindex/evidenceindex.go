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
// validated (proofcontract.Validate). A pack that fails
// to parse yields an invalid entry with the parse error
// as its sole problem and no summary fields filled in,
// since nothing in it can be trusted. A pack that parses
// but fails validation still contributes its summary
// fields alongside its problems, so the index shows what
// the pack claims to be and why it does not meet the bar.
//
// Guardrails: read-only and offline, no network I/O,
// deterministic output (entries sorted by directory,
// problems as returned by proofcontract, already sorted).
package evidenceindex

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// PackFile is the file name expected inside each pack
// directory.
const PackFile = "evidence-pack.json"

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
	Valid        bool
	Problems     []string
}

// Scan indexes root and its immediate subdirectories as
// described in the package documentation. Entries are
// sorted by Dir. An error is returned only when root
// itself cannot be read or is not a directory; problems
// with individual packs are reported in their entries,
// never as a Scan error.
func Scan(root string) ([]Entry, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("evidence index: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("evidence index: %s is not a directory", root)
	}
	root = filepath.Clean(root)

	entries := []Entry{}
	if _, err := os.Stat(filepath.Join(root, PackFile)); err == nil {
		entries = append(entries, scanDir(root))
	}

	dirEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("evidence index: %w", err)
	}
	for _, de := range dirEntries {
		if !de.IsDir() {
			// Plain files, and symlinks (including
			// symlinks to directories), are not packs.
			continue
		}
		entries = append(entries, scanDir(filepath.Join(root, de.Name())))
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Dir < entries[j].Dir
	})
	return entries, nil
}

// scanDir indexes a single pack directory. It never
// fails: every problem becomes an invalid entry.
func scanDir(dir string) Entry {
	entry := Entry{Dir: dir, Problems: []string{}}

	data, err := os.ReadFile(filepath.Join(dir, PackFile))
	if err != nil {
		if os.IsNotExist(err) {
			entry.Problems = append(entry.Problems,
				fmt.Sprintf("missing %s", PackFile))
		} else {
			entry.Problems = append(entry.Problems,
				fmt.Sprintf("cannot read %s: %v", PackFile, err))
		}
		return entry
	}

	pack, err := proofcontract.Parse(data)
	if err != nil {
		entry.Problems = append(entry.Problems,
			fmt.Sprintf("cannot parse %s: %v", PackFile, err))
		return entry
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

	result := proofcontract.Validate(pack)
	entry.Valid = result.Valid
	entry.Problems = append(entry.Problems, result.Problems...)
	return entry
}

// Markdown renders entries as a Markdown summary: total,
// valid and invalid counts, then one table row per entry
// in the order given (Scan returns them sorted by Dir).
// Cell text is escaped so titles or rules containing
// pipes or newlines cannot break the table.
func Markdown(entries []Entry) string {
	valid := 0
	for _, e := range entries {
		if e.Valid {
			valid++
		}
	}

	var b strings.Builder
	b.WriteString("# Evidence pack index\n\n")
	fmt.Fprintf(&b, "- Total: %d\n", len(entries))
	fmt.Fprintf(&b, "- Valid: %d\n", valid)
	fmt.Fprintf(&b, "- Invalid: %d\n", len(entries)-valid)

	if len(entries) == 0 {
		b.WriteString("\nNo evidence packs found.\n")
		return b.String()
	}

	b.WriteString("\n| Dir | Title | Severity | OWASP | CWE | Owner | Accessed as | Verdict | Rule | Marker SHA-256 | Valid | Problems |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, e := range entries {
		validCell := "no"
		if e.Valid {
			validCell = "yes"
		}
		cells := []string{
			e.Dir, e.Title, e.Severity, e.OWASP, e.CWE,
			e.Owner, e.AccessedAs, e.Verdict, e.Rule,
			e.MarkerSHA256, validCell,
			strings.Join(e.Problems, "; "),
		}
		for i, c := range cells {
			cells[i] = escapeCell(c)
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	return b.String()
}

// escapeCell makes arbitrary text safe for one Markdown
// table cell; empty text renders as "-".
func escapeCell(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
