// Package autorizeimport parses Autorize-style verdict
// exports (CSV and JSON) into the verdict labels
// internal/benchmanifest scores: "positive",
// "negative" and "indeterminate".
//
// Autorize (the Burp extension) prints three verdicts:
// "Bypassed!", "Is enforced!" and "Is enforced??" —
// the last is its "cannot tell" bucket and maps to
// indeterminate, never silently to either side. Real
// exports that reach a spreadsheet or a hand-edited
// file pick up variants (case, spacing, "Is Enforced???",
// "Not bypassed", full-width punctuation); those are
// normalised here, in one audited place, instead of in
// every operator's spreadsheet.
//
// Honest limits, by design:
//
//   - This parses Autorize-style exports, not a frozen
//     Autorize file format: Autorize rows are keyed by
//     request, not by benchmark case, so the operator
//     must add a case_id column/key mapping each row
//     to a sealed benchmanifest case. Rows without one
//     are refused — guessing the mapping from a URL
//     would quietly corrupt the benchmark.
//   - Anything outside the known vocabulary is refused,
//     including plausible-sounding labels ("Is not
//     enforced!", "partially bypassed", "n/a"): an
//     import that guesses is worse than one that stops.
//     "unknown" is refused too; only an explicit
//     indeterminate verdict counts as indeterminate.
//   - Duplicates are refused even when they agree, and
//     case IDs differing only by letter case are
//     refused as ambiguous.
//   - Credential-bearing columns/row keys
//     (authorization, cookie, token, jwt, ...) refuse
//     the whole file: strip session material before
//     import. Other extra columns (method, url, note,
//     ...) are read and dropped, never stored in the
//     result. In the JSON map shape the keys are case
//     IDs, not field names, so a case called
//     "token-replay-1" is a case, not a credential.
//   - Errors never echo row content: no verdict text,
//     no URL, no header value — only line/entry numbers
//     and case IDs that already passed the strict ID
//     charset. A token pasted into the wrong column
//     must not come back out in a log.
package autorizeimport

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// Input caps. A benchmark arm is hundreds of cases,
// not millions; caps keep a wrong file (a HAR dump, a
// response body) from being parsed as verdicts.
const (
	MaxInputBytes = 4 << 20 // 4 MiB
	MaxVerdicts   = 10000
	MaxCaseIDLen  = 128
	MaxVerdictLen = 64
	MaxFieldBytes = 8192
)

// Label vocabulary, identical to benchmanifest's
// NormaliseLabel output.
const (
	Positive      = "positive"
	Negative      = "negative"
	Indeterminate = "indeterminate"
)

// Canonical Autorize spellings for each label.
const (
	canonicalPositive      = "Bypassed!"
	canonicalNegative      = "Is enforced!"
	canonicalIndeterminate = "Is enforced??"
)

// Sentinel errors; wrap-check with errors.Is.
var (
	ErrTooLarge        = errors.New("autorizeimport: input exceeds size cap")
	ErrEmpty           = errors.New("autorizeimport: no verdicts in input")
	ErrDuplicate       = errors.New("autorizeimport: duplicate case ID")
	ErrAmbiguous       = errors.New("autorizeimport: ambiguous verdict")
	ErrUnknownVerdict  = errors.New("autorizeimport: unrecognised verdict")
	ErrCredentialField = errors.New("autorizeimport: credential-bearing field present; strip session material before import")
	ErrBadCaseID       = errors.New("autorizeimport: invalid case ID")
)

// Verdict is one imported row. Label is the
// benchmanifest vocabulary; Source is the operator's
// original verdict text (trimmed), kept for audit —
// it passed the strict vocabulary check, so it cannot
// carry a pasted secret.
type Verdict struct {
	CaseID string `json:"case_id"`
	Label  string `json:"label"`
	Source string `json:"source"`
}

// Result is a parsed export: verdicts sorted by case
// ID (byte order) so output is deterministic
// regardless of input row order.
type Result struct {
	Verdicts []Verdict `json:"verdicts"`
}

// Counts tallies labels; indeterminate stays its own
// bucket.
type Counts struct {
	Positive      int
	Negative      int
	Indeterminate int
}

func (r Result) Counts() Counts {
	var c Counts
	for _, v := range r.Verdicts {
		switch v.Label {
		case Positive:
			c.Positive++
		case Negative:
			c.Negative++
		case Indeterminate:
			c.Indeterminate++
		}
	}
	return c
}

// Summary is a deterministic one-line tally.
func (r Result) Summary() string {
	c := r.Counts()
	return fmt.Sprintf("%d verdict(s): %d positive, %d negative, %d indeterminate",
		len(r.Verdicts), c.Positive, c.Negative, c.Indeterminate)
}

// Map returns case ID -> label, ready for
// benchmanifest.Manifest.ScoreExternal / ScoreAll.
func (r Result) Map() map[string]string {
	out := make(map[string]string, len(r.Verdicts))
	for _, v := range r.Verdicts {
		out[v.CaseID] = v.Label
	}
	return out
}

// CanonicalMap returns case ID -> canonical Autorize
// spelling ("Bypassed!" / "Is enforced!" /
// "Is enforced??"), the shape of
// examples/bench-verdicts-sample.json. A hand-built
// verdict with a label outside the vocabulary maps
// to "" — never silently to indeterminate.
func (r Result) CanonicalMap() map[string]string {
	out := make(map[string]string, len(r.Verdicts))
	for _, v := range r.Verdicts {
		out[v.CaseID] = canonical(v.Label)
	}
	return out
}

// sortedVerdicts validates r (a hand-built Result is
// checked exactly as ScoreVerdicts checks it) and
// returns a copy sorted by case ID; r is not mutated.
// Rendering never trusts the struct: a formula-shaped
// case ID, an unknown label, a duplicate, or a source
// disagreeing with its label refuses instead of
// reaching a spreadsheet or a downstream parser.
func (r Result) sortedVerdicts() ([]Verdict, error) {
	if err := validateVerdicts(r); err != nil {
		return nil, err
	}
	sorted := append([]Verdict{}, r.Verdicts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].CaseID < sorted[j].CaseID })
	return sorted, nil
}

// JSON renders the result deterministically: verdicts
// are validated and sorted and the shape is a struct,
// so equal inputs always produce equal bytes. An empty
// result renders "verdicts": [], never null.
func (r Result) JSON() ([]byte, error) {
	sorted, err := r.sortedVerdicts()
	if err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(Result{Verdicts: sorted}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("autorizeimport: %w", err)
	}
	return append(raw, '\n'), nil
}

// CSV renders case_id,label,source rows in sorted
// order. The result is validated first (see
// sortedVerdicts): case IDs are restricted to a safe
// charset and labels/sources to the known vocabulary,
// so no cell can start a spreadsheet formula.
func (r Result) CSV() ([]byte, error) {
	sorted, err := r.sortedVerdicts()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"case_id", "label", "source"}); err != nil {
		return nil, fmt.Errorf("autorizeimport: %w", err)
	}
	for _, v := range sorted {
		if err := w.Write([]string{v.CaseID, v.Label, v.Source}); err != nil {
			return nil, fmt.Errorf("autorizeimport: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("autorizeimport: %w", err)
	}
	return buf.Bytes(), nil
}

func canonical(label string) string {
	switch label {
	case Positive:
		return canonicalPositive
	case Negative:
		return canonicalNegative
	case Indeterminate:
		return canonicalIndeterminate
	default:
		// Unknown label (hand-built Result only; Parse
		// and NormaliseVerdict never produce one). ""
		// signals invalid — folding it into
		// indeterminate would silently invent a verdict.
		return ""
	}
}

// NormaliseVerdict maps one raw verdict string onto
// the benchmanifest label vocabulary and returns the
// canonical Autorize spelling. It accepts the three
// Autorize verdicts and their export variants (case,
// spacing, underscore/hyphen separators, full-width
// punctuation, "?" runs of 1–4 on enforced, "!" runs
// of 1–4), the protocol's "Not bypassed", and
// benchmanifest's own synonyms (confirmed /
// not_confirmed / inconclusive / ...). Mixed "?!"
// punctuation, a questioned bypass ("Bypassed?"), and
// hedged labels ("maybe bypassed") are ErrAmbiguous;
// everything else outside the vocabulary is
// ErrUnknownVerdict. The raw text is never echoed in
// the error.
func NormaliseVerdict(raw string) (label, canon string, err error) {
	if len(raw) > MaxVerdictLen {
		return "", "", fmt.Errorf("%w: longer than %d bytes", ErrUnknownVerdict, MaxVerdictLen)
	}
	if !utf8.ValidString(raw) {
		return "", "", fmt.Errorf("%w: not valid UTF-8", ErrUnknownVerdict)
	}
	s := normaliseText(raw)
	if s == "" {
		return "", "", fmt.Errorf("%w: empty", ErrUnknownVerdict)
	}
	// A trailing full stop is spreadsheet punctuation,
	// not meaning: "Bypassed!." == "Bypassed!".
	s = strings.TrimRight(s, ".")
	s = strings.TrimSpace(s)
	// Spaces inside the trailing punctuation run
	// ("Is enforced ? ?") are export noise too.
	for {
		joined := strings.ReplaceAll(strings.ReplaceAll(s, " !", "!"), " ?", "?")
		if joined == s {
			break
		}
		s = joined
	}
	if s == "" {
		return "", "", fmt.Errorf("%w: empty", ErrUnknownVerdict)
	}
	// Split core words from the trailing !/? run. The
	// punctuation carries the meaning in Autorize's
	// vocabulary ("Is enforced!" vs "Is enforced??"),
	// so it is parsed, not stripped blindly.
	i := len(s)
	for i > 0 && (s[i-1] == '!' || s[i-1] == '?') {
		i--
	}
	core := strings.TrimSpace(s[:i])
	suffix := s[i:]
	if len(suffix) > 4 {
		return "", "", fmt.Errorf("%w: excessive verdict punctuation", ErrAmbiguous)
	}
	if strings.Contains(suffix, "!") && strings.Contains(suffix, "?") {
		return "", "", fmt.Errorf("%w: mixed ! and ? punctuation", ErrAmbiguous)
	}
	questioned := strings.Contains(suffix, "?")

	switch core {
	case "bypassed", "confirmed", "positive", "flagged":
		if questioned {
			return "", "", fmt.Errorf("%w: questioned positive verdict", ErrAmbiguous)
		}
		label = Positive
	case "is enforced", "enforced":
		if questioned {
			label = Indeterminate
		} else {
			label = Negative
		}
	case "not bypassed", "not confirmed", "negative", "clean":
		if questioned {
			return "", "", fmt.Errorf("%w: questioned negative verdict", ErrAmbiguous)
		}
		label = Negative
	case "inconclusive", "indeterminate", "uncertain":
		label = Indeterminate
	default:
		if looksAmbiguous(core) {
			return "", "", fmt.Errorf("%w: hedged or compound verdict", ErrAmbiguous)
		}
		return "", "", ErrUnknownVerdict
	}

	// Cross-check against benchmanifest so the two
	// vocabularies can never drift apart silently.
	canon = canonical(label)
	if got, ok := benchmanifest.NormaliseLabel(canon); !ok || got != label {
		return "", "", fmt.Errorf("autorizeimport: internal label mismatch for %q", label)
	}
	return label, canon, nil
}

// looksAmbiguous spots hedged/compound labels that a
// human might argue about; they are refused as
// ambiguous rather than unknown so the operator knows
// the row needs a decision, not a typo fix.
func looksAmbiguous(core string) bool {
	if strings.Contains(core, "bypassed") && strings.Contains(core, "enforced") {
		return true
	}
	for _, hedge := range []string{"maybe", "possibly", "partially", "partial", "unclear", "probably", "likely", "seems", "appears"} {
		if strings.Contains(core, hedge) {
			return true
		}
	}
	return false
}

// normaliseText folds export artefacts: BOM, zero-width
// characters, non-breaking/full-width spaces,
// full-width ! and ?, underscore/hyphen separators,
// repeated whitespace, and letter case.
func normaliseText(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		switch r {
		case '\ufeff', '\u200b', '\u200c', '\u200d', '\u2060':
			// dropped
		case '\u00a0', '\u3000', '\t', '\r', '\n':
			b.WriteByte(' ')
		case '！':
			b.WriteByte('!')
		case '？':
			b.WriteByte('?')
		case '_', '-':
			b.WriteByte(' ')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// validCaseID restricts IDs to the charset sealed
// manifests use, which also makes an ID safe to quote
// in errors and CSV cells. A URL, an email, or a
// token pasted as an ID fails here and is not echoed.
func validCaseID(id string) bool {
	if id == "" || len(id) > MaxCaseIDLen {
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case i > 0 && (r == '.' || r == '_' || r == '-'):
		default:
			return false
		}
	}
	return true
}

// collector accumulates verdicts with duplicate and
// ambiguity checks shared by the CSV and JSON paths.
type collector struct {
	byID   map[string]string // exact ID -> where first seen
	byFold map[string]string // lower-cased ID -> exact ID
	out    []Verdict
}

func newCollector() *collector {
	return &collector{byID: map[string]string{}, byFold: map[string]string{}}
}

// add validates one row. where is a content-free
// locator ("line 3", "entry 2") safe for errors.
func (c *collector) add(where, caseID, rawVerdict string) error {
	caseID = strings.TrimSpace(caseID)
	if !validCaseID(caseID) {
		return fmt.Errorf("autorizeimport: %s: %w (want 1-%d chars of [A-Za-z0-9._-], starting alphanumeric)",
			where, ErrBadCaseID, MaxCaseIDLen)
	}
	if prev, dup := c.byID[caseID]; dup {
		return fmt.Errorf("autorizeimport: %s: %w %q (first seen at %s); duplicates are refused even when they agree",
			where, ErrDuplicate, caseID, prev)
	}
	if prev, clash := c.byFold[strings.ToLower(caseID)]; clash {
		return fmt.Errorf("autorizeimport: %s: %w: case IDs %q and %q differ only by letter case",
			where, ErrAmbiguous, prev, caseID)
	}
	if len(c.out) >= MaxVerdicts {
		return fmt.Errorf("autorizeimport: %s: %w: more than %d verdicts", where, ErrTooLarge, MaxVerdicts)
	}
	label, _, err := NormaliseVerdict(rawVerdict)
	if err != nil {
		return fmt.Errorf("autorizeimport: %s, case %q: %w", where, caseID, err)
	}
	c.byID[caseID] = where
	c.byFold[strings.ToLower(caseID)] = caseID
	c.out = append(c.out, Verdict{
		CaseID: caseID,
		Label:  label,
		Source: strings.TrimSpace(rawVerdict),
	})
	return nil
}

func (c *collector) result() (Result, error) {
	if len(c.out) == 0 {
		return Result{}, ErrEmpty
	}
	sort.Slice(c.out, func(i, j int) bool { return c.out[i].CaseID < c.out[j].CaseID })
	return Result{Verdicts: c.out}, nil
}

// readCapped reads at most MaxInputBytes, refusing
// larger input instead of truncating it (a truncated
// export would silently drop verdicts).
func readCapped(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("autorizeimport: read input: %w", err)
	}
	if len(raw) > MaxInputBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, MaxInputBytes)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, fmt.Errorf("autorizeimport: input contains NUL bytes; not a text export")
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("autorizeimport: input is not valid UTF-8")
	}
	return raw, nil
}

// Parse sniffs the format from the first non-space
// byte: '{' or '[' is JSON, anything else is CSV.
func Parse(r io.Reader) (Result, error) {
	raw, err := readCapped(r)
	if err != nil {
		return Result{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Result{}, ErrEmpty
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return parseJSON(raw)
	}
	return parseCSV(raw)
}

// ParseCSV parses a comma-delimited export with a
// header row. Recognised columns (case/space/
// underscore-insensitive): case_id|case|id and
// verdict|status|enforcement|enforcement_status|
// result|label|autorize_verdict. Other columns are
// dropped unread beyond a length cap, except
// credential-bearing ones, which refuse the file.
// Note "status" is taken as the verdict column: an
// export whose status column holds HTTP codes must
// rename it, and having both a verdict and a status
// column is refused as ambiguous rather than guessed.
func ParseCSV(r io.Reader) (Result, error) {
	raw, err := readCapped(r)
	if err != nil {
		return Result{}, err
	}
	return parseCSV(raw)
}

// ParseJSON parses any of:
//
//	{"case-id": "Bypassed!", ...}            (bench-verdicts shape)
//	[{"case_id": "...", "verdict": "..."}]   (row array)
//	{"verdicts": [ ...rows... ]}             (wrapped; "results" too)
//
// Duplicate keys (including two aliases for the same
// field in one row), non-string IDs/labels, nested
// values in extra fields, credential-bearing row
// keys, and trailing data are all refused. Map-shape
// keys are case IDs (see the package doc), so cases
// named e.g. "token-replay-1" import normally; a case
// literally named "verdicts" or "results" is ambiguous
// with the wrapper shape and needs the row shape.
func ParseJSON(r io.Reader) (Result, error) {
	raw, err := readCapped(r)
	if err != nil {
		return Result{}, err
	}
	return parseJSON(raw)
}

// fieldKind classifies a header/key name.
type fieldKind int

const (
	fieldExtra fieldKind = iota
	fieldCaseID
	fieldVerdict
	fieldCredential
)

// normaliseFieldName folds "Case ID", "case_id" and
// "case-id" together.
func normaliseFieldName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch r {
		case ' ', '_', '-', '.', '\ufeff':
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

func classifyField(name string) fieldKind {
	n := normaliseFieldName(name)
	switch n {
	case "caseid", "case", "id":
		return fieldCaseID
	case "verdict", "status", "enforcement", "enforcementstatus",
		"result", "label", "autorizeverdict", "verdictlabel":
		return fieldVerdict
	}
	if isCredentialField(n) || isCredentialFieldName(n) {
		return fieldCredential
	}
	return fieldExtra
}

// isCredentialFieldName covers credential-bearing
// field names that isCredentialField deliberately
// does not: that check is shared with ground-truth
// class labels, where "csrf", "jwt-none" and
// "session-fixation" are legitimate strata, not
// session material. As column/row-key names they are
// credentials and refuse the file. ("author" and
// friends stay extra: no auth-prefix matching.)
func isCredentialFieldName(normalised string) bool {
	switch normalised {
	case "pwd", "sid", "otp", "pin", "authz":
		return true
	}
	for _, frag := range []string{
		"jwt", "csrf", "xsrf", "accesskey", "signingkey",
		"authheader", "passphrase", "passcode",
		"sessiondata", "sessionvalue", "sessionkey",
	} {
		if strings.Contains(normalised, frag) {
			return true
		}
	}
	return false
}

func isCredentialField(normalised string) bool {
	switch normalised {
	case "auth", "bearer", "session", "sessionid", "cookie", "cookies":
		return true
	}
	for _, frag := range []string{
		"authorization", "cookie", "token", "password", "passwd",
		"secret", "apikey", "credential", "privatekey",
	} {
		if strings.Contains(normalised, frag) {
			return true
		}
	}
	return false
}

func parseCSV(raw []byte) (Result, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1 // checked manually for a clearer error
	r.LazyQuotes = false
	r.TrimLeadingSpace = false
	r.ReuseRecord = false

	header, err := r.Read()
	if err == io.EOF {
		return Result{}, ErrEmpty
	}
	if err != nil {
		return Result{}, csvErr(err)
	}
	if len(header) == 1 && strings.ContainsAny(header[0], ";\t") {
		return Result{}, fmt.Errorf("autorizeimport: header looks semicolon/tab-delimited; re-export as comma-delimited CSV")
	}
	idCol, verdictCol := -1, -1
	seenNames := map[string]int{}
	for i, name := range header {
		if len(name) > MaxFieldBytes {
			return Result{}, fmt.Errorf("autorizeimport: header column %d exceeds %d bytes", i+1, MaxFieldBytes)
		}
		n := normaliseFieldName(name)
		if n == "" {
			return Result{}, fmt.Errorf("autorizeimport: header column %d is empty", i+1)
		}
		if prev, dup := seenNames[n]; dup {
			return Result{}, fmt.Errorf("autorizeimport: header columns %d and %d have the same name; ambiguous export", prev+1, i+1)
		}
		seenNames[n] = i
		switch classifyField(name) {
		case fieldCredential:
			return Result{}, fmt.Errorf("autorizeimport: header column %d: %w", i+1, ErrCredentialField)
		case fieldCaseID:
			if idCol >= 0 {
				return Result{}, fmt.Errorf("autorizeimport: header columns %d and %d both look like the case ID column; keep one", idCol+1, i+1)
			}
			idCol = i
		case fieldVerdict:
			if verdictCol >= 0 {
				return Result{}, fmt.Errorf("autorizeimport: header columns %d and %d both look like the verdict column; keep one (rename an HTTP status column)", verdictCol+1, i+1)
			}
			verdictCol = i
		}
	}
	if idCol < 0 {
		return Result{}, fmt.Errorf("autorizeimport: no case_id column in header; add one mapping each row to a sealed manifest case")
	}
	if verdictCol < 0 {
		return Result{}, fmt.Errorf("autorizeimport: no verdict column in header (want verdict/status/enforcement/result/label)")
	}

	c := newCollector()
	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, csvErr(err)
		}
		line, _ := r.FieldPos(0)
		where := fmt.Sprintf("line %d", line)
		if len(record) != len(header) {
			return Result{}, fmt.Errorf("autorizeimport: %s: %d field(s), header has %d", where, len(record), len(header))
		}
		empty := true
		for _, f := range record {
			if len(f) > MaxFieldBytes {
				return Result{}, fmt.Errorf("autorizeimport: %s: field exceeds %d bytes", where, MaxFieldBytes)
			}
			if strings.TrimSpace(f) != "" {
				empty = false
			}
		}
		if empty {
			return Result{}, fmt.Errorf("autorizeimport: %s: empty row", where)
		}
		if err := c.add(where, record[idCol], record[verdictCol]); err != nil {
			return Result{}, err
		}
	}
	return c.result()
}

// csvErr keeps only position info from encoding/csv
// errors; they never carry field content, and this
// keeps it that way if that ever changes.
func csvErr(err error) error {
	var perr *csv.ParseError
	if errors.As(err, &perr) {
		return fmt.Errorf("autorizeimport: CSV parse error at line %d, column %d", perr.Line, perr.Column)
	}
	return fmt.Errorf("autorizeimport: CSV parse error")
}

func parseJSON(raw []byte) (Result, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	c := newCollector()

	tok, err := dec.Token()
	if err != nil {
		return Result{}, jsonErr(err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return Result{}, fmt.Errorf("autorizeimport: JSON top level must be an object or array of verdicts")
	}
	switch delim {
	case '[':
		if err := parseJSONRows(dec, c); err != nil {
			return Result{}, err
		}
	case '{':
		if err := parseJSONObject(dec, c); err != nil {
			return Result{}, err
		}
	default:
		return Result{}, fmt.Errorf("autorizeimport: JSON top level must be an object or array of verdicts")
	}
	// Trailing data after the top-level value.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return Result{}, fmt.Errorf("autorizeimport: trailing data after JSON value")
		}
		return Result{}, jsonErr(err)
	}
	return c.result()
}

func jsonErr(err error) error {
	// encoding/json syntax errors carry offsets, not
	// content; keep only that.
	var serr *json.SyntaxError
	if errors.As(err, &serr) {
		return fmt.Errorf("autorizeimport: JSON syntax error at byte offset %d", serr.Offset)
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return fmt.Errorf("autorizeimport: truncated JSON")
	}
	return fmt.Errorf("autorizeimport: JSON parse error")
}

// parseJSONRows consumes row objects until ']'. The
// opening '[' is already consumed.
func parseJSONRows(dec *json.Decoder, c *collector) error {
	entry := 0
	for dec.More() {
		entry++
		where := fmt.Sprintf("entry %d", entry)
		if err := parseJSONRow(dec, c, where); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // ']'
		return jsonErr(err)
	}
	return nil
}

func parseJSONRow(dec *json.Decoder, c *collector, where string) error {
	tok, err := dec.Token()
	if err != nil {
		return jsonErr(err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("autorizeimport: %s: row must be a JSON object with case_id and verdict", where)
	}
	var caseID, verdict string
	haveID, haveVerdict := false, false
	seen := map[string]bool{}
	for dec.More() {
		key, err := nextKey(dec)
		if err != nil {
			return err
		}
		n := normaliseFieldName(key)
		if seen[n] {
			return fmt.Errorf("autorizeimport: %s: duplicate key in row object", where)
		}
		seen[n] = true
		switch classifyField(key) {
		case fieldCredential:
			return fmt.Errorf("autorizeimport: %s: %w", where, ErrCredentialField)
		case fieldCaseID:
			if haveID {
				return fmt.Errorf("autorizeimport: %s: two case ID keys in one row; keep one", where)
			}
			s, err := nextString(dec, where, "case ID")
			if err != nil {
				return err
			}
			caseID, haveID = s, true
		case fieldVerdict:
			if haveVerdict {
				return fmt.Errorf("autorizeimport: %s: two verdict keys in one row; keep one", where)
			}
			s, err := nextString(dec, where, "verdict")
			if err != nil {
				return err
			}
			verdict, haveVerdict = s, true
		default:
			if err := skipScalar(dec, where); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return jsonErr(err)
	}
	if !haveID {
		return fmt.Errorf("autorizeimport: %s: row has no case_id; add one mapping it to a sealed manifest case", where)
	}
	if !haveVerdict {
		return fmt.Errorf("autorizeimport: %s: row has no verdict", where)
	}
	return c.add(where, caseID, verdict)
}

// parseJSONObject handles the map shape and the
// wrapped-rows shape. The opening '{' is consumed.
func parseJSONObject(dec *json.Decoder, c *collector) error {
	seen := map[string]bool{}
	wrapped := false
	entries := 0
	for dec.More() {
		key, err := nextKey(dec)
		if err != nil {
			return err
		}
		n := normaliseFieldName(key)
		if n == "verdicts" || n == "results" {
			if wrapped || entries > 0 {
				return fmt.Errorf("autorizeimport: wrapper key mixed with verdict entries; use one shape only")
			}
			wrapped = true
			tok, err := dec.Token()
			if err != nil {
				return jsonErr(err)
			}
			if delim, ok := tok.(json.Delim); !ok || delim != '[' {
				return fmt.Errorf("autorizeimport: wrapper value must be an array of row objects")
			}
			if err := parseJSONRows(dec, c); err != nil {
				return err
			}
			continue
		}
		if wrapped {
			return fmt.Errorf("autorizeimport: wrapper key mixed with verdict entries; use one shape only")
		}
		if seen[n] {
			// Exact duplicates are caught by the
			// collector too, but a case-only difference
			// in keys must not slip past as two cases.
			return fmt.Errorf("autorizeimport: %w: keys differing only by case/separators", ErrDuplicate)
		}
		seen[n] = true
		// No credential-field check here: in the map
		// shape the key is a case ID, not a field name,
		// and the value must still pass the strict
		// verdict vocabulary — so "token-replay-1" is a
		// case (as it already was via CSV and row JSON),
		// and no secret can hide in the value.
		entries++
		label, err := nextString(dec, "verdict map", "verdict label")
		if err != nil {
			return err
		}
		if err := c.add("verdict map", key, label); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return jsonErr(err)
	}
	return nil
}

func nextKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", jsonErr(err)
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("autorizeimport: expected a JSON object key")
	}
	if len(key) > MaxFieldBytes {
		return "", fmt.Errorf("autorizeimport: JSON key exceeds %d bytes", MaxFieldBytes)
	}
	return key, nil
}

// nextString requires a JSON string; numbers, booleans
// and null as IDs/labels are refused, not coerced.
func nextString(dec *json.Decoder, where, what string) (string, error) {
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", jsonErr(err)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("autorizeimport: %s: %s must be a string", where, what)
	}
	if len(s) > MaxFieldBytes {
		return "", fmt.Errorf("autorizeimport: %s: %s exceeds %d bytes", where, what, MaxFieldBytes)
	}
	return s, nil
}

// skipScalar drops an extra field's value. Nested
// objects/arrays are refused: verdict rows are flat,
// and a nested blob is where session material hides.
func skipScalar(dec *json.Decoder, where string) error {
	var v any
	if err := dec.Decode(&v); err != nil {
		return jsonErr(err)
	}
	switch t := v.(type) {
	case nil, bool, json.Number:
		return nil
	case string:
		if len(t) > MaxFieldBytes {
			return fmt.Errorf("autorizeimport: %s: field exceeds %d bytes", where, MaxFieldBytes)
		}
		return nil
	default:
		return fmt.Errorf("autorizeimport: %s: nested value in verdict row; rows must be flat", where)
	}
}
