// Package matrixreport renders authorization-matrix rows
// (the authz-matrix command's JSON output) as a
// client-grade Markdown summary.
//
// The verification-first rule is stated on the face of
// the report: only reportable rows are findings.
// Candidates (confirmed once, or confirmed without a
// clean second run) and inconclusive rows are shown for
// triage and are never presented as confirmed issues.
//
// Pure and offline: deterministic output for the same
// inputs, no network I/O, inputs never mutated.
package matrixreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Row is one authorization-matrix check result. The JSON
// tags match the authz-matrix command's --json-out shape
// exactly, so its output parses straight into []Row.
type Row struct {
	Name string `json:"name"`
	// Kind is read|write|function when the matrix run
	// recorded it (2026-12-16); absent in older JSON.
	Kind string `json:"kind,omitempty"`
	// Owner/AccessedAs/Path (2026-12-26): perm-coverage
	// tuple fields; absent in older JSON.
	Owner           string `json:"owner,omitempty"`
	AccessedAs      string `json:"accessed_as,omitempty"`
	Path            string `json:"path,omitempty"`
	Method          string `json:"method"`
	Verdict         string `json:"verdict"`
	Class           string `json:"class,omitempty"`
	Rule            string `json:"rule,omitempty"`
	Reportable      bool   `json:"reportable"`
	Candidate       bool   `json:"candidate,omitempty"`
	CleanupVerified bool   `json:"cleanup_verified"`
	Detail          string `json:"detail"`
	DurationMillis  int64  `json:"duration_ms"`
}

// ParseRows decodes matrix rows from JSON (a JSON array
// of Row, as written by authz-matrix --json-out). An
// empty array or JSON null yields an empty, non-nil
// slice; malformed input is an error, never a partial
// result.
//
// Duplicate and case-variant keys are refused (lane AY
// wave7 2026-12-30), as in proofcontract.Parse and
// calibrate: Go's decoder silently keeps the last
// duplicate and matches keys case-insensitively, so
// {"reportable":false,"reportable":true} — or a sole
// "Reportable" — would render a finding a strict reader
// of the same bytes does not see. Unknown (future)
// fields still parse; only ambiguity is refused.
func ParseRows(data []byte) ([]Row, error) {
	if err := rejectDuplicateRowKeys(data); err != nil {
		return nil, fmt.Errorf("parse matrix rows: %w", err)
	}
	var rows []Row
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("parse matrix rows: %w", err)
	}
	if rows == nil {
		rows = []Row{}
	}
	return rows, nil
}

// rowJSONKeys is the canonical key spelling of every Row
// field, read from the struct tags so it cannot drift.
var rowJSONKeys = func() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeOf(Row{})
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}()

// foldRowKey folds a key the way Go's decoder matches
// field names: case-insensitively, with long s (ſ)
// folding onto s (the Kelvin sign lowercases to k).
func foldRowKey(key string) string {
	return strings.ReplaceAll(strings.ToLower(key), "ſ", "s")
}

// rejectDuplicateRowKeys token-scans the document and
// fails on any object repeating a key (exact, escaped
// or case-folded spelling — the decoder token already
// unescapes), and on a known Row key spelled
// non-canonically. The offending key is never echoed:
// it can itself be credential-shaped. Syntax errors
// are left for json.Unmarshal to report in ParseRows.
func rejectDuplicateRowKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanRowValue(dec, 0, false); err != errStopRowScan {
		return err
	}
	return nil
}

// errStopRowScan aborts the duplicate-key scan on a
// syntax error (lane J 2026-12-31, fuzz-found): the
// scan used to return nil on a Token error, and the
// parent array/object loop re-entered on the same stuck
// decoder position forever. Unmarshal still reports the
// syntax error itself.
var errStopRowScan = fmt.Errorf("stop row scan")

func scanRowValue(dec *json.Decoder, depth int, rowObject bool) error {
	// Real rows nest ~2 levels; cap recursion well below
	// the decoder's own nesting limit.
	if depth > 128 {
		return fmt.Errorf("matrix rows JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return errStopRowScan // syntax/EOF: Unmarshal reports it
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return errStopRowScan
			}
			key, _ := keyTok.(string)
			folded := foldRowKey(key)
			if seen[folded] {
				return fmt.Errorf("duplicate JSON object key")
			}
			seen[folded] = true
			if rowObject && rowJSONKeys[folded] && !rowJSONKeys[key] {
				return fmt.Errorf("non-canonical JSON object key")
			}
			if err := scanRowValue(dec, depth+1, false); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // consume '}'
	case '[':
		for dec.More() {
			// Elements of the root array are the rows;
			// deeper arrays are unknown-field content.
			if err := scanRowValue(dec, depth+1, depth == 0); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // consume ']'
	}
	return nil
}

// counts buckets rows without double counting, so the
// buckets always sum to the total checks run:
// reportable, candidate, inconclusive, not confirmed,
// and other (INDETERMINATE / ERROR / unknown /
// confirmed-but-unclassified). An indeterminate row is
// counted, never vanished, and never promoted.
type counts struct {
	reportable   int
	candidates   int
	inconclusive int
	notConfirmed int
	other        int
}

func countRows(rows []Row) counts {
	var c counts
	for _, row := range rows {
		switch {
		case effectiveReportable(row):
			c.reportable++
		case effectiveCandidate(row):
			c.candidates++
		case verdictIs(row.Verdict, "INCONCLUSIVE"):
			c.inconclusive++
		case verdictIs(row.Verdict, "NOT_CONFIRMED"):
			c.notConfirmed++
		default:
			c.other++
		}
	}
	return c
}

// effectiveReportable is the only route into the
// findings section: the row must be flagged reportable
// AND carry a CONFIRMED verdict in a class that can be
// a finding. A hand-edited row claiming reportable with
// an INCONCLUSIVE / NOT_CONFIRMED / INDETERMINATE
// verdict, or a cache_leak / field_stripped_read class
// (which the oracle downgrades, never reports), is
// demoted to its verdict bucket instead of promoted.
func effectiveReportable(row Row) bool {
	return row.Reportable && verdictIs(row.Verdict, "CONFIRMED") &&
		!nonReportableClass(row.Class) && !nonConfirmingRule(row.Rule) &&
		!sameIdentity(row.Owner, row.AccessedAs)
}

// sameIdentity reports whether two recorded identities
// are the same identity however spelled (case, padding,
// homoglyph, invisible split). Lane J 2026-12-31: a row
// accessed as its own owner is expected access, not
// cross-identity proof, so it can never be a finding or
// candidate. A blank side is unrecorded (legacy rows)
// and binds nothing.
func sameIdentity(a, b string) bool {
	fold := func(s string) string {
		s = foldDisguise(s)
		var out []rune
		for _, r := range s {
			if latin, ok := lookalikeLatin[r]; ok {
				r = latin
			}
			if isInvisibleRune(r) {
				continue
			}
			out = append(out, r)
		}
		return strings.ToLower(strings.Join(strings.Fields(string(out)), " "))
	}
	fa, fb := fold(a), fold(b)
	return fa != "" && fa == fb
}

// nonConfirmingRule reports whether the row's rule is a
// known non-confirming oracle rule (binding downgrade,
// shared baseline, refusal, ...). Such a rule beside a
// CONFIRMED verdict is a relabelled row: the oracle
// downgraded or refused, so the row can never be a
// finding or candidate however its flags were edited.
// Unknown free-text rules bind nothing (legacy rows).
// The shared set lives in proofcontract (2026-12-24) so
// this surface cannot drift from pack validation.
func nonConfirmingRule(rule string) bool {
	// Wave3 lane P 2026-12-25: NormalizeRuleName folds
	// only - . space tab, so "shared/baseline",
	// "shared\u200bbaseline", a NBSP separator or a
	// fullwidth spelling slipped a known downgrade rule
	// past the demotion and counted as a finding. Fold
	// those disguises to plain separators first.
	check := func(v string) bool {
		v = strings.Map(func(r rune) rune {
			switch r {
			case '/', '\\', ':', ';', ',', '|':
				return ' '
			}
			return r
		}, foldDisguise(v))
		return proofcontract.IsNonConfirmingRule(
			proofcontract.NormalizeRuleName(v))
	}
	if check(rule) {
		return true
	}
	// Second reading (review 2026-12-28 second pass):
	// an invisible rune inside a word stands for
	// nothing, not a separator — "acce\u200bss_refused"
	// reads access_refused, and separator-folding alone
	// split it into an unknown rule that counted as a
	// finding, the hole sibling surfaces fixed first.
	dropped := strings.Map(func(r rune) rune {
		if isInvisibleRune(r) {
			return -1
		}
		return r
	}, rule)
	return dropped != rule && check(dropped)
}

// isInvisibleRune reports whether r renders as nothing:
// format characters (zero-width, soft hyphen, bidi
// controls, BOM, tag characters), the invisible specials,
// and blank fillers (Hangul fillers, braille blank) that
// are letters/symbols by category, not Cf.
func isInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		(r >= '\ufff0' && r <= '\ufff8') || r == '\u180e' ||
		r == '\u115f' || r == '\u1160' || r == '\u3164' ||
		r == '\uffa0' || r == '\u2800'
}

// foldDisguise canonicalises lookalike spellings of a
// vocabulary label: fullwidth ASCII folds to ASCII,
// Unicode spaces become plain spaces, and zero-width /
// bidi format characters drop out, so a disguised
// "cache\u200bleak" or fullwidth rule binds exactly
// like its plain spelling (wave3 lane P 2026-12-25).
func foldDisguise(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uFF01' && r <= '\uFF5E':
			return r - 0xFEE0
		case r == '\u3000' || r == '\u00A0' ||
			(r >= '\u2000' && r <= '\u200A') ||
			r == '\u202F' || r == '\u205F':
			return ' '
		case isInvisibleRune(r):
			// A separator, not a deletion: dropping it
			// would join "cache\u200bleak" into the
			// unknown "cacheleak" instead of cache_leak.
			return ' '
		}
		return r
	}, s)
}

// EffectiveReportable is effectiveReportable for other
// surfaces rendering the same rows (clientreport counts
// and tables): the raw Reportable flag alone never
// counts — verdict, class and rule must all agree the
// row is a finding (lane AY 2026-12-24).
func EffectiveReportable(row Row) bool {
	return effectiveReportable(row)
}

// EffectiveCandidate is effectiveCandidate for other
// surfaces rendering the same rows.
func EffectiveCandidate(row Row) bool {
	return effectiveCandidate(row)
}

// authenticityNote is stated on the face of both
// formats: this report renders matrix JSON rows supplied
// to it; it is not a signed evidence pack and checks no
// manifest or signature.
const authenticityNote = "This report is rendered from matrix JSON rows " +
	"supplied to it; it is not a signed evidence pack, no manifest or " +
	"signature was checked, and pack authenticity is not verified by " +
	"this report. Authenticated findings travel as evidence packs " +
	"verified with verify-pack (and --signature with an out-of-band " +
	"public key)."

// effectiveCandidate mirrors that rule for candidates:
// confirmed once, not reportable. A candidate flag on a
// non-confirmed verdict does not manufacture a candidate.
func effectiveCandidate(row Row) bool {
	return !effectiveReportable(row) && row.Candidate &&
		verdictIs(row.Verdict, "CONFIRMED") &&
		!nonReportableClass(row.Class) && !nonConfirmingRule(row.Rule) &&
		!sameIdentity(row.Owner, row.AccessedAs)
}

func nonReportableClass(class string) bool {
	canonical, known := canonicalClass(class)
	return known && (canonical == "cache_leak" ||
		canonical == "field_stripped_read")
}

// canonicalClass normalises a recorded class label
// (case, surrounding space, separator spelling) to
// the oracle's class vocabulary. known is false for a
// blank or unrecognised label. Any run of
// non-alphanumeric characters is one separator, so a
// downgrade class disguised as "cache.leak",
// "cache__leak", "cache/leak" or with zero-width /
// NBSP / fullwidth characters still binds as
// cache_leak and can never count as a finding
// (wave3 lane P 2026-12-25: only -/space/tab folded
// before, and every other spelling was promoted).
func canonicalClass(class string) (canonical string, known bool) {
	normalised := proofcontract.FoldIdentityLabel(class)
	var b strings.Builder
	sep := false
	for _, r := range normalised {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if sep && b.Len() > 0 {
				b.WriteByte('_')
			}
			sep = false
			b.WriteRune(r)
		} else {
			sep = true
		}
	}
	collapsed := b.String()
	switch collapsed {
	case "object_read", "field_stripped_read", "object_write",
		"object_delete", "state_transition", "cache_leak",
		"function_level":
		return collapsed, true
	}
	// Glued spellings bind too (wave-7 2026-12-26):
	// FoldIdentityLabel drops zero-width characters, so
	// "cache\u200bleak" arrives as "cacheleak".
	switch strings.ReplaceAll(collapsed, "_", "") {
	case "objectread":
		return "object_read", true
	case "fieldstrippedread":
		return "field_stripped_read", true
	case "objectwrite":
		return "object_write", true
	case "objectdelete":
		return "object_delete", true
	case "statetransition":
		return "state_transition", true
	case "cacheleak":
		return "cache_leak", true
	case "functionlevel":
		return "function_level", true
	}
	if collapsed == "" {
		return "", false
	}
	// Unknown label: keep the recorded spelling for
	// triage display (classLabel marks it unclassified);
	// only the known-class binding uses the collapsed
	// form above.
	return strings.ToLower(strings.TrimSpace(class)), false
}

// classLabel is the class as presented to the client:
// canonical when recognised, "-" when unrecorded, and
// "unclassified" for an unrecognised label (never
// presented as a real finding class). A recorded kind
// that disagrees with the class is shown alongside it
// so a function-level (BFLA) check is never silently
// labelled a plain object read, and vice versa. A
// function check with no recorded class is labelled
// function_level, the only class that kind produces.
// Only a CONFIRMED verdict earns a class label at all
// (wave8A): a recorded or kind-implied class beside
// INCONCLUSIVE / NOT_CONFIRMED reads like a finding.
func classLabel(row Row) string {
	if !verdictIs(row.Verdict, "CONFIRMED") {
		return "-"
	}
	canonical, known := canonicalClass(row.Class)
	kind := strings.ReplaceAll(
		proofcontract.FoldIdentityLabel(row.Kind), "_", "-")
	kindKnown := kind == "read" || kind == "write" || kind == "function" || kind == "markerless-delete"
	kindSuffix := ""
	if kind != "" && !kindKnown {
		kindSuffix = " (kind: unclassified)"
	} else if kindKnown && known && !kindMatchesClass(kind, canonical) {
		kindSuffix = " (kind: " + kind + ")"
	}
	switch {
	case known:
		return canonical + kindSuffix
	case canonical == "" && kind == "function":
		return "function_level"
	case canonical == "":
		if kindKnown {
			return "- (kind: " + kind + ")"
		}
		return "-" + kindSuffix
	default:
		// Keep the recorded label visible for triage,
		// but never present it as a real finding class.
		return "unclassified (" + canonical + ")" + kindSuffix
	}
}

func kindMatchesClass(kind, class string) bool {
	switch kind {
	case "read":
		return class == "object_read" || class == "field_stripped_read" ||
			class == "cache_leak"
	case "write":
		return class == "object_write" || class == "object_delete" ||
			class == "state_transition"
	case "function":
		return class == "function_level"
	case "markerless-delete":
		return class == "object_delete"
	}
	return false
}

// verdictIs compares a verdict against a canonical form
// (e.g. NOT_CONFIRMED), tolerating case and runs of
// space, tab, hyphen or underscore separators
// ("not confirmed", "not-confirmed", "not\tconfirmed").
func verdictIs(verdict, canonical string) bool {
	var b strings.Builder
	separator := false
	for _, r := range strings.ToUpper(proofcontract.FoldIdentityLabel(verdict)) {
		if r == ' ' || r == '\t' || r == '-' || r == '_' {
			separator = true
			continue
		}
		if separator && b.Len() > 0 {
			b.WriteByte('_')
		}
		separator = false
		b.WriteRune(r)
	}
	return b.String() == canonical
}

// Markdown renders the client-grade summary: title, the
// two identities the matrix ran under, outcome counts,
// the full table of checks, a findings section (with
// fix guidance) for reportable rows only, and cleanup
// warnings for any row whose cleanup was not verified.
func Markdown(rows []Row, owner, accessedAs string) string {
	c := countRows(rows)
	var b strings.Builder

	b.WriteString("# B0LA-HUNT3R authorization matrix report\n\n")
	b.WriteString("> Verification-first: a check is a **finding** only when it is\n")
	b.WriteString("> reportable — confirmed under the second-run reproduction rule.\n")
	b.WriteString("> Candidates and inconclusive checks are listed for triage and\n")
	b.WriteString("> are not confirmed issues.\n")
	fmt.Fprintf(&b, "> %s\n\n", authenticityNote)

	b.WriteString("## Scope\n\n")
	fmt.Fprintf(&b, "- Owner identity: %s\n", identityOrUnspecified(owner))
	fmt.Fprintf(&b, "- Accessed as: %s\n", identityOrUnspecified(accessedAs))
	fmt.Fprintf(&b, "- Checks run: %d\n", len(rows))
	if sameIdentity(owner, accessedAs) {
		b.WriteString("- ⚠ Owner and accessed-as are the same identity: " +
			"access by the owner is expected and is not cross-identity " +
			"proof, so same-identity rows are never findings.\n")
	}
	b.WriteString("\n")

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Reportable findings: %d\n", c.reportable)
	fmt.Fprintf(&b, "- Candidates (not reportable): %d\n", c.candidates)
	fmt.Fprintf(&b, "- Inconclusive: %d\n", c.inconclusive)
	fmt.Fprintf(&b, "- Not confirmed: %d\n", c.notConfirmed)
	fmt.Fprintf(&b, "- Other (indeterminate/unclassified): %d\n", c.other)
	fmt.Fprintf(&b, "- Total checks: %d\n\n", len(rows))

	b.WriteString("## Checks\n\n")
	if len(rows) == 0 {
		b.WriteString("No checks were recorded.\n\n")
	} else {
		b.WriteString("| Check | Method | Verdict | Class | Rule | Reportable | Candidate | Cleanup verified | Duration (ms) | Detail |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
		for _, row := range rows {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %t | %t | %t | %d | %s |\n",
				cell(row.Name), cell(row.Method), cell(row.Verdict),
				cell(classLabel(row)), cell(ruleOrDash(row.Rule)), effectiveReportable(row),
				effectiveCandidate(row),
				row.CleanupVerified, durationOrZero(row.DurationMillis), cell(row.Detail))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings\n\n")
	findings := 0
	for _, row := range rows {
		if !effectiveReportable(row) {
			continue
		}
		findings++
		fmt.Fprintf(&b, "### %s — %s\n\n", inline(row.Name), inline(row.Method))
		fmt.Fprintf(&b, "- Verdict: %s\n", inline(row.Verdict))
		fmt.Fprintf(&b, "- Class: %s\n", inline(classLabel(row)))
		if strings.TrimSpace(row.Rule) != "" {
			fmt.Fprintf(&b, "- Rule: %s\n", inline(row.Rule))
		}
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, "- Evidence: %s\n", inline(row.Detail))
		}
		if !row.CleanupVerified {
			b.WriteString("- ⚠ Cleanup unverified for this finding: the test " +
				"object may not have been restored to its original state " +
				"(see Cleanup below).\n")
		}
		b.WriteString("- Fix:\n")
		b.WriteString("  - Enforce ownership in the data layer with a scoped lookup — " +
			"query by object ID **and** the authenticated owner/tenant " +
			"(e.g. `WHERE id = ? AND owner_id = ?`) — rather than fetching " +
			"the object first and checking ownership afterwards in one handler. " +
			"Apply it to every method (read, write and delete), not only the " +
			"handler that was reported.\n")
		b.WriteString("  - Return **404** for another user's object, identical to a " +
			"nonexistent object, so the response cannot be used as an " +
			"existence oracle.\n")
		b.WriteString("  - Add a two-user regression test: the owner creates the " +
			"object, a second user attempts each method against it and is " +
			"refused (404), and the owner still succeeds. Run it in CI so " +
			"the fix cannot silently regress.\n")
		b.WriteString("\n")
	}
	if findings == 0 {
		b.WriteString("No reportable findings. Candidates and inconclusive checks, " +
			"if any, still need a clean confirming run before they can be " +
			"reported as issues.\n\n")
	}

	b.WriteString("## Cleanup\n\n")
	warnings := 0
	for _, row := range rows {
		if row.CleanupVerified {
			continue
		}
		warnings++
		fmt.Fprintf(&b, "- ⚠ Cleanup not verified for **%s** (%s): the test object "+
			"may not have been restored to its original state. Verify or "+
			"restore it manually before retesting or handing the target back.",
			inline(row.Name), inline(row.Method))
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, " Detail: %s", inline(row.Detail))
		}
		b.WriteString("\n")
	}
	switch {
	case warnings > 0:
		// Warnings listed above.
	case len(rows) == 0:
		b.WriteString("No checks were recorded, so there is no cleanup to verify.\n")
	default:
		b.WriteString("Cleanup verified for every check.\n")
	}

	return b.String()
}

// ruleOrDash shows the recorded oracle rule verbatim
// (scrubbed by the renderers) so shared/binding/refusal
// reasons are visible on triage rows, "-" when unrecorded.
// durationOrZero clamps a negative recorded duration
// (lane J 2026-12-31): impossible accounting must not
// render verbatim in a client table.
func durationOrZero(ms int64) int64 {
	if ms < 0 {
		return 0
	}
	return ms
}

func ruleOrDash(rule string) string {
	if strings.TrimSpace(rule) == "" {
		return "-"
	}
	return rule
}

func identityOrUnspecified(identity string) string {
	if strings.TrimSpace(identity) == "" {
		return "(not specified)"
	}
	return inline(identity)
}

// cell escapes a value for a Markdown table cell: pipes
// and other Markdown/HTML structure characters are
// escaped so untrusted row text cannot split the cell,
// inject markup or links, or break the table row;
// newlines become <br>.
func cell(s string) string {
	s = scrubText(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = escapeMarkdown(s)
	s = strings.NewReplacer("\n", "<br>", "\t", " ").Replace(s)
	return s
}

// inline flattens a value for use in a heading or list
// item: newlines collapse to spaces and Markdown/HTML
// structure characters are escaped, so untrusted row
// text cannot break the report structure or inject
// markup, links or emphasis into it.
func inline(s string) string {
	s = scrubText(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s)
	return escapeMarkdown(s)
}

var markdownEscaper = strings.NewReplacer(
	// '&' first in intent (the replacer is simultaneous):
	// an unescaped entity in row text ("&#61;", "&Tab;")
	// decodes when the Markdown renders, spoofing the
	// literal text the report meant to show (2026-12-28).
	"&", "&amp;",
	`\`, `\\`,
	"`", "\\`",
	"*", `\*`,
	"[", `\[`,
	"]", `\]`,
	"<", "&lt;",
	">", "&gt;",
	"|", `\|`,
	"~", `\~`,
)

func escapeMarkdown(s string) string {
	return markdownEscaper.Replace(s)
}

var (
	// Authorization/Cookie header values run to end of
	// line so "Basic <b64>" and "session=a; theme=b"
	// cannot leak past the first token.
	headerRe = regexp.MustCompile(`(?i)\b(authorization|cookie)(\s*[:=]\s*)([^\r\n]+)`)
	bearerRe = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	basicRe  = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	// Labelled secrets with an explicit separator, or a
	// quoted value: password=..., "api_key": "...",
	// client_secret: ... The separator may be entity- or
	// percent-encoded ("password&#61;...", "api_key%3D...",
	// 2026-12-28): the value is just as readable, and the
	// entity form renders as a literal '=' in Markdown.
	// Ordinary prose ("password reset required") has
	// neither and is left alone.
	// Label parity (review 2026-12-30): suffix forms
	// (password_hash=, token_value=, otp_code=),
	// camelCase names (dbPassword=), *_key names
	// (encryption_key=) and credential/csrf labels
	// leaked verbatim while sibling surfaces redacted
	// them. Suffixes are an allowlist (hash/value/
	// code) so token_count/password_policy stay
	// vocabulary; the camelCase alternative is
	// case-sensitive so monkey= stays readable.
	labelledRe = regexp.MustCompile(
		`(?i)(^|[^A-Za-z0-9])((?:authorization|cookie|api[-_. ]?key|access[-_ ]?token|refresh[-_ ]?token|auth[-_ ]?token|auth[-_ ]?code|verification[-_ ]?code|token|pass[-_. ]?word|passwd|pwd|pass[-_. ]?phrase|passcode|jwt|bearer|auth|client[-_ ]?secret|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?key|secret|jsessionid|phpsessid|session[-_ ]?id|session|sid|otp|totp|pin|cvv|signature|private[-_ ]?key|credentials?|csrf|xsrf|key|recovery[-_ ]?code|backup[-_ ]?code|mfa[-_ ]?code|database[-_ ]?url|connection[-_ ]?string|dsn)(?:[-_.](?:hash|value|code))*|[a-z0-9]+(?:[-_.][a-z0-9]+)*[-_.]key|(?-i:[A-Za-z][A-Za-z0-9]*?(?:Password|Passwd|Passphrase|Passcode|Secret|Token|ApiKey|APIKey|AccessKey|PrivateKey|SessionId|SessionID|Credential|Credentials)(?:Value|Hash|Code|Key)?))(["']?\s*(?:[:=]|&#0*(?:61|58);?|&#[xX]0*(?:3d|3a);?|&(?:equals|colon);|%3[da])\s*|\s+is\s+|\s+)("[^"]*"|'[^']*'|[^\s,;|]+)`)
	// Credentials embedded in a free-text URL, and
	// secret-shaped query parameters in one.
	urlCredRe     = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	querySecretRe = regexp.MustCompile(`(?i)([?&](?:session|auth|key|sig|signature|access_token|token|api_key|password|secret)=)[^\s&]+`)
	// Well-known token shapes pasted bare into free text.
	// Token-shape parity with evidenceindex
	// (review 2026-12-30).
	tokenShapeRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}|rk_live_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|npm_[A-Za-z0-9]{8,}|hf_[A-Za-z0-9]{8,}|glpat-[A-Za-z0-9_-]{8,}|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|xapp-[A-Za-z0-9-]{10,}|ya29\.[A-Za-z0-9_-]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|xai-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{32,}|shpat_[a-f0-9]{32}|sq0(?:atp|csp)-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	emailRe      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// lookalikeLatin maps Cyrillic/Greek letters that display
// as Latin to the letter they display as, for secret-label
// detection only (review 2026-12-28 third pass): a label
// spelled "pаssword" (Cyrillic а) reads as password to a
// reviewer but matched no ASCII label, so its value
// reached the report. Detection runs on a folded copy;
// the rendered text keeps its original spelling, so
// ordinary non-Latin prose is never mangled.
var lookalikeLatin = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'Н': 'H', 'К': 'K',
	'М': 'M', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
	'ѕ': 's', 'һ': 'h', 'к': 'k', 'н': 'h', 'т': 't',
	'в': 'b', 'ӏ': 'l', 'ԁ': 'd', 'Α': 'A', 'Β': 'B', 'Ε': 'E',
	'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N',
	'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'α': 'a',
	'ε': 'e', 'ι': 'i', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'χ': 'x', 'κ': 'k', 'ν': 'v', 'υ': 'u', 'ω': 'w', 'η': 'n',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i',
	'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o',
	'ö': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ý': 'y',
	'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A', 'Å': 'A',
	'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E', 'Ì': 'I', 'Í': 'I',
	'Î': 'I', 'Ï': 'I', 'Ò': 'O', 'Ó': 'O', 'Ô': 'O', 'Õ': 'O',
	'Ö': 'O', 'Ù': 'U', 'Ú': 'U', 'Û': 'U', 'Ü': 'U', 'Ý': 'Y',
	'Ñ': 'N', 'Ç': 'C',
}

// redactLookalikeLabels runs re over a lookalike-folded
// copy of s (fullwidth Latin and homoglyph letters fold
// rune-for-rune to ASCII) and replaces the value group's
// span in the original text with [redacted]. accept, when
// given, vets the folded submatches (the prose guards).
// Text with no lookalikes is returned untouched; the
// plain passes in scrubText handle it.
func redactLookalikeLabels(s string, re *regexp.Regexp, valueGroup int,
	accept func(sub []string) bool) string {
	// Lane J 2026-12-31: the fold also covers circled and
	// mathematical letters, accented letters, combining
	// marks spliced into a label (dropped, so the fold is
	// no longer rune-for-rune and each folded rune carries
	// its original index), and Unicode spaces — the NBSP
	// "password\u00a0is\u00a0…" form read as the label
	// but matched nothing.
	orig := []rune(s)
	// Leetspeak label spellings fold rune-for-rune at
	// their token positions (lane J 2026-12-31).
	leetAt := map[int]rune{}
	if folded := leetFoldTokens(s); folded != s {
		fr := []rune(folded)
		for i := range orig {
			if i < len(fr) && fr[i] != orig[i] {
				leetAt[i] = fr[i]
			}
		}
	}
	var foldedRunes []rune
	var origIndex []int // folded rune -> original rune index
	changed := false
	for i, r := range orig {
		mapped := r
		drop := false
		if m, ok := leetAt[i]; ok {
			mapped = m
		}
		switch {
		case r >= '\uFF01' && r <= '\uFF5E':
			mapped = r - 0xFEE0
		case r >= 0x24b6 && r <= 0x24cf: // circled capitals
			mapped = 'A' + (r - 0x24b6)
		case r >= 0x24d0 && r <= 0x24e9: // circled small
			mapped = 'a' + (r - 0x24d0)
		case r >= 0x1d400 && r <= 0x1d6a5: // mathematical
			mapped = foldMathRune(r)
		case r >= 0x0300 && r <= 0x036f:
			drop = true // combining mark split
		case r == '\u3000' || r == '\u00a0' ||
			(r >= '\u2000' && r <= '\u200a') ||
			r == '\u202f' || r == '\u205f':
			mapped = ' '
		default:
			if latin, ok := lookalikeLatin[r]; ok {
				mapped = latin
			}
		}
		if drop || mapped != r {
			changed = true
		}
		if drop {
			continue
		}
		foldedRunes = append(foldedRunes, mapped)
		origIndex = append(origIndex, i)
	}
	if !changed {
		return s
	}
	folded := string(foldedRunes)
	matches := re.FindAllStringSubmatchIndex(folded, -1)
	if len(matches) == 0 {
		return s
	}
	// Byte offset in folded -> folded rune index.
	runeAt := make(map[int]int, len(foldedRunes)+1)
	n := 0
	for i := range folded {
		runeAt[i] = n
		n++
	}
	runeAt[len(folded)] = n
	origAt := func(byteOff int) int {
		fr := runeAt[byteOff]
		if fr >= len(origIndex) {
			return len(orig)
		}
		return origIndex[fr]
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		vs, ve := m[2*valueGroup], m[2*valueGroup+1]
		if vs < 0 {
			continue
		}
		if accept != nil {
			sub := make([]string, len(m)/2)
			for i := range sub {
				if m[2*i] >= 0 {
					sub[i] = folded[m[2*i]:m[2*i+1]]
				}
			}
			if !accept(sub) {
				continue
			}
		}
		rs, reEnd := origAt(vs), origAt(ve)
		if rs < last {
			continue
		}
		b.WriteString(string(orig[last:rs]))
		b.WriteString("[redacted]")
		last = reEnd
	}
	b.WriteString(string(orig[last:]))
	return b.String()
}

// foldMathRune maps mathematical alphanumeric ranges to
// ASCII (lane J 2026-12-31, same blocks the sibling
// surfaces fold).
func foldMathRune(r rune) rune {
	blocks := []struct{ start, length rune }{
		{0x1d400, 52}, {0x1d434, 52}, {0x1d468, 52},
		{0x1d49c, 52}, {0x1d4d0, 52}, {0x1d504, 52},
		{0x1d538, 52}, {0x1d56c, 52}, {0x1d5a0, 52},
		{0x1d5d4, 52}, {0x1d608, 52}, {0x1d63c, 52},
		{0x1d670, 52},
	}
	for _, block := range blocks {
		if r >= block.start && r < block.start+block.length {
			off := r - block.start
			if off < 26 {
				return 'A' + off
			}
			return 'a' + (off - 26)
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start)
		}
	}
	return r
}

// labelledSepAccept reports whether a labelledRe match's
// separator/value shape is a labelled secret rather than
// prose: an explicit (or entity/percent-encoded)
// separator, "password is <value>" (wave3 lane P
// 2026-12-25), or a quoted value. Plain prose after a
// label word ("password reset required") stays.
func labelledSepAccept(sep, val string) bool {
	lowerSep := strings.ToLower(sep)
	return strings.ContainsAny(sep, ":=") ||
		strings.Contains(lowerSep, "is") ||
		strings.Contains(sep, "&#") ||
		strings.Contains(sep, "%") ||
		strings.Contains(lowerSep, "&equals;") ||
		strings.Contains(lowerSep, "&colon;") ||
		strings.HasPrefix(val, "\"") || strings.HasPrefix(val, "'")
}

// scrubText masks raw canary markers and secret-shaped
// values in operator- or target-influenced text before
// it reaches a client deliverable (2026-12-17 marker
// masking, extended 2026-12-19): exact markers keep
// their hash form, variants and secrets become a fixed
// placeholder (never a partial echo). ANSI/control and
// bidi/zero-width format characters are stripped so
// free text cannot spoof the rendered report, and
// Unicode line separators become plain newlines for
// the renderers to flatten.
func scrubText(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\u2028' || r == '\u2029' || r == '\u0085':
			return '\n'
		case (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f ||
			isInvisibleRune(r):
			// Every invisible rune, not an enumerated
			// subset: a soft hyphen / word joiner / tag
			// character inside a secret label otherwise
			// hid the label from labelledRe and the
			// value reached the report (review
			// 2026-12-28 second pass).
			return -1
		}
		return r
	}, s)
	// Wave3 lane P 2026-12-25: FindMarkers + a narrow
	// variant regex left disguised markers recoverable
	// in the client report (b0la_canary_<hex>, space /
	// dot separators, percent-encoded or \u002d-escaped
	// or fullwidth prefix). canary.MaskMarkers is the
	// shared masking contract for every spelling and
	// keeps the hash form.
	s = canary.MaskMarkers(s)
	s = privateKeyRe.ReplaceAllString(s, "[redacted-private-key]")
	// Lookalike-spelled labels ("pаssword=…", fullwidth
	// "ｐａｓｓｗｏｒｄ＝…") first, on a folded copy; the
	// plain passes below remain the backstop (review
	// 2026-12-28 third pass).
	s = redactLookalikeLabels(s, headerRe, 3, nil)
	s = redactLookalikeLabels(s, bearerRe, 2, nil)
	s = redactLookalikeLabels(s, basicRe, 1, func(sub []string) bool {
		return strings.ContainsAny(sub[1], "0123456789+/=")
	})
	s = redactLookalikeLabels(s, labelledRe, 4, func(sub []string) bool {
		return labelledSepAccept(sub[3], sub[4])
	})
	s = headerRe.ReplaceAllString(s, "$1$2[redacted]")
	s = bearerRe.ReplaceAllString(s, "Bearer [redacted]")
	s = basicRe.ReplaceAllStringFunc(s, func(m string) string {
		// Only redact credential-shaped values, not the
		// prose phrase "basic authentication".
		parts := strings.Fields(m)
		if len(parts) == 2 && strings.ContainsAny(parts[1], "0123456789+/=") {
			return "Basic [redacted]"
		}
		return m
	})
	s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	s = tokenShapeRe.ReplaceAllString(s, "[redacted-token]")
	s = labelledRe.ReplaceAllStringFunc(s, func(m string) string {
		// A bare-space separator only counts when the
		// value is quoted; unquoted prose after a label
		// word ("password reset required") stays.
		sub := labelledRe.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		sep, val := sub[3], sub[4]
		if !labelledSepAccept(sep, val) {
			return m
		}
		return sub[1] + sub[2] + sep + "[redacted]"
	})
	s = urlCredRe.ReplaceAllString(s, "$1[redacted]@")
	s = querySecretRe.ReplaceAllString(s, "$1[redacted]")
	s = emailRe.ReplaceAllString(s, "[redacted-email]")
	return s
}

// leetFoldTokens folds leetspeak spellings of sensitive
// labels (lane J 2026-12-31: "passw0rd=", "p@ssword=",
// "$ecret=", "t0ken=" read as the label but matched no
// pattern; SARIF already folded these). Only a token
// whose folded form carries a sensitive stem folds, so
// ordinary digit-bearing text is untouched — and
// unallocated: the scan is byte-wise and the input is
// returned as-is when no token qualifies.
func leetFoldTokens(s string) string {
	isToken := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '$' ||
			c == '_' || c == '-'
	}
	leetByte := func(c byte) (byte, bool) {
		switch c {
		case '0':
			return 'o', true
		case '1':
			return 'i', true
		case '3':
			return 'e', true
		case '4':
			return 'a', true
		case '5':
			return 's', true
		case '7':
			return 't', true
		case '@':
			return 'a', true
		case '$':
			return 's', true
		}
		return c, false
	}
	var out []byte
	for i := 0; i < len(s); {
		if !isToken(s[i]) {
			i++
			continue
		}
		j := i
		hasLeet, hasLetter := false, false
		for j < len(s) && isToken(s[j]) {
			if _, ok := leetByte(s[j]); ok {
				hasLeet = true
			}
			if (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') {
				hasLetter = true
			}
			j++
		}
		if hasLeet && hasLetter {
			folded := make([]byte, j-i)
			for k := i; k < j; k++ {
				folded[k-i], _ = leetByte(s[k])
			}
			stemCheck := strings.ToLower(strings.NewReplacer(
				"_", "", "-", "").Replace(string(folded)))
			for _, stem := range leetSensitiveStems {
				if strings.Contains(stemCheck, stem) {
					if out == nil {
						out = []byte(s)
					}
					copy(out[i:j], folded)
					break
				}
			}
		}
		i = j
	}
	if out == nil {
		return s
	}
	return string(out)
}

var leetSensitiveStems = []string{"password", "passwd", "passphrase",
	"secret", "token", "apikey", "session", "authorization", "cookie",
	"credential", "bearer", "privatekey", "clientsecret",
	"accesstoken", "authtoken"}
