package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
)

// cmdTaxonomy classifies confirmed finding descriptors
// from a JSON file into bolataxonomy's operational
// families. Input is either a bare array of descriptors
// or an object wrapping one under "findings", matching
// the shapes report packs already emit. Classification
// is a labelling step over findings the oracle has
// already confirmed; it never creates a finding, and
// shared-by-design or invalid descriptors come back
// unclassified with their reasons rather than being
// forced into a family.
//
// Errors never echo the file path, its contents, or an
// unknown argument: a findings file can carry sensitive
// routes, and an unknown --flag=value would write the
// value to stderr/logs.
const taxonomyUsage = "usage: b0la-hunt3r taxonomy <findings.json> [--json]"

// taxonomyMaxInputBytes caps the findings file, matching
// the sibling commands: the read was unbounded before the
// 2026-12-22 review, so a stray huge file could exhaust
// memory before validation ran.
const taxonomyMaxInputBytes = 8 << 20

// taxonomyView is the --json shape: every classification
// in input order plus the family summary, whose
// percentages cover all families (zero counts included)
// so two runs diff cleanly.
type taxonomyView struct {
	// Lane BD 2026-12-24: classification is a labelling
	// step over descriptors assumed already confirmed;
	// it does not confirm findings and checks no pack
	// manifest/signature, so authenticity is never
	// verified by this output.
	ClassificationOnly   bool                          `json:"classification_only"`
	AuthenticityVerified bool                          `json:"authenticity_verified"`
	Note                 string                        `json:"note"`
	Classifications      []bolataxonomy.Classification `json:"classifications"`
	Summary              bolataxonomy.Summary          `json:"summary"`
}

// taxonomyHonestyNote is stated on the face of both
// formats (lane BD 2026-12-24).
const taxonomyHonestyNote = "classification only: descriptors are assumed " +
	"already confirmed by the deterministic oracle; this output does not " +
	"confirm findings, and authenticity is not verified (no pack manifest " +
	"or signature was checked; verify packs with verify-pack and " +
	"--signature with an out-of-band public key)."

func cmdTaxonomy(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	path := ""
	asJSON := false
	seenFlag := map[string]bool{}
	for _, arg := range argv {
		switch {
		case arg == "--json":
			if seenFlag[arg] {
				fmt.Fprintln(stderr, taxonomyUsage)
				return 2
			}
			seenFlag[arg] = true
			asJSON = true
		case strings.HasPrefix(arg, "-"):
			// Never echo the argument: an unknown
			// --flag=value would write the value to
			// stderr/logs.
			fmt.Fprintln(stderr, taxonomyUsage)
			return 2
		default:
			if path != "" {
				fmt.Fprintln(stderr, taxonomyUsage)
				return 2
			}
			path = arg
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, taxonomyUsage)
		return 2
	}
	raw, err := readFileCapped(path, taxonomyMaxInputBytes)
	if err != nil {
		fmt.Fprintln(stderr, "ERROR: cannot read input file")
		return 2
	}
	descriptors, err := parseTaxonomyInput(raw)
	if err != nil {
		fmt.Fprintln(stderr, "ERROR: invalid input: want a JSON array of descriptors or {\"findings\":[...]}")
		return 2
	}
	classifications := bolataxonomy.ClassifyAll(descriptors)
	summary := bolataxonomy.SummarizeClassifications(classifications)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		view := taxonomyJSONView(classifications, summary)
		if err := enc.Encode(view); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "BOLA taxonomy (%d findings)\n", summary.Total)
	fmt.Fprintf(stdout, "  note: %s\n", taxonomyHonestyNote)
	if summary.Total == 0 {
		fmt.Fprintln(stdout, "  no findings")
	} else {
		fmt.Fprintf(stdout, "  %-4s %-8s %-28s %-24s %s\n",
			"#", "METHOD", "PATH", "FAMILY", "SEVERITY")
		for i, c := range classifications {
			fmt.Fprintf(stdout, "  %-4d %-8s %-28s %-24s %s\n",
				i+1,
				taxonomyCell(c.Descriptor.Method),
				taxonomyCell(c.Descriptor.Path),
				c.Family, c.SeverityHint)
			fmt.Fprintf(stdout, "       fix: %s\n", c.FixRecommendation)
			if c.Downgraded {
				fmt.Fprintln(stdout, "       downgraded: shared by design")
			}
		}
	}
	fmt.Fprintf(stdout, "Summary: total=%d classified=%d unclassified=%d shared_by_design=%d\n",
		summary.Total, summary.Classified, summary.Unclassified, summary.SharedByDesign)
	for _, fc := range summary.Families {
		fmt.Fprintf(stdout, "  %-24s %d (%.1f%%)\n", fc.Family, fc.Count, fc.Percent)
	}
	return 0
}

// taxonomyMaxPathEchoRunes bounds the descriptor path in
// the --json echo. The human table already bounds its cell;
// the JSON view goes into report packs, so an unbounded path
// (or one carrying a query token) must not ride along whole
// (review R4, 2026-12-22).
const taxonomyMaxPathEchoRunes = 256

// taxonomyJSONView builds the --json shape with each
// descriptor path bounded and any query/fragment redacted:
// classification needs the route template, never the query
// string a recorded path may carry. The input slice and its
// classifications are not mutated.
func taxonomyJSONView(classifications []bolataxonomy.Classification, summary bolataxonomy.Summary) taxonomyView {
	out := make([]bolataxonomy.Classification, len(classifications))
	copy(out, classifications)
	for i := range out {
		out[i].Descriptor.Path = boundTaxonomyPathEcho(out[i].Descriptor.Path)
	}
	return taxonomyView{
		ClassificationOnly:   true,
		AuthenticityVerified: false,
		Note:                 taxonomyHonestyNote,
		Classifications:      out,
		Summary:              summary,
	}
}

func boundTaxonomyPathEcho(p string) string {
	suffix := ""
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		suffix = string(p[i]) + "[redacted]"
		p = p[:i]
	}
	if r := []rune(p); len(r) > taxonomyMaxPathEchoRunes {
		p = string(r[:taxonomyMaxPathEchoRunes]) + "..."
	}
	return p + suffix
}

// parseTaxonomyInput accepts a bare descriptor array or
// a {"findings":[...]} wrapper. Anything else — malformed
// JSON, a scalar, an object without "findings", trailing
// data after the value, or an unknown field anywhere — is
// an input error. Unknown fields are rejected rather than
// ignored (review R4): a misspelled "shared_by_design" was
// silently dropped, so intended sharing could be classified
// into a BOLA family. The returned error carries no input
// bytes, so callers can report it without leaking contents.
func parseTaxonomyInput(raw []byte) ([]bolataxonomy.Descriptor, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var descriptors []bolataxonomy.Descriptor
	switch trimmed[0] {
	case '[':
		if err := dec.Decode(&descriptors); err != nil {
			return nil, err
		}
	case '{':
		// Pointer slice distinguishes a missing/null
		// "findings" (input error) from an empty one.
		var wrapped struct {
			Findings *[]bolataxonomy.Descriptor `json:"findings"`
		}
		if err := dec.Decode(&wrapped); err != nil {
			return nil, err
		}
		if wrapped.Findings == nil {
			return nil, fmt.Errorf("missing findings")
		}
		descriptors = *wrapped.Findings
	default:
		return nil, fmt.Errorf("unexpected JSON value")
	}
	// Reject trailing data: one value per file, so a
	// concatenated second document is never silently
	// ignored.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	if descriptors == nil {
		descriptors = []bolataxonomy.Descriptor{}
	}
	return descriptors, nil
}

// taxonomyCell renders a descriptor field for the human
// table: control characters (including newlines and
// terminal escapes from an untrusted findings file) are
// replaced, and an empty field shows as "-".
func taxonomyCell(s string) string {
	s = strings.Map(func(r rune) rune {
		// Control and format characters (bidi overrides,
		// zero-width joins) from an untrusted findings
		// file must not reach the terminal raw.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, strings.TrimSpace(s))
	// Bound the cell: an adversarial megabyte path must
	// not flood the table (review 2026-12-22).
	if r := []rune(s); len(r) > 128 {
		s = string(r[:128]) + "..."
	}
	if s == "" {
		return "-"
	}
	return s
}
