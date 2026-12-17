// Package csvguard inventories CSV export shapes in
// recorded responses and the formula-injection surface
// inside them.
//
// Why it matters: spreadsheet applications execute cell
// content that starts with =, +, - or @ as a formula.
// When an export contains attacker-controlled values (a
// display name, a comment, a ticket title) starting with
// one of those characters, whoever opens the CSV in
// Excel/Sheets runs the formula — data exfiltration via
// HYPERLINK/IMPORTXML and worse. Tab/carriage-return
// prefixes are the classic sanitiser bypass: they are
// trimmed by the spreadsheet, exposing the formula.
//
// Verdicts:
//   - csvguard_formula_cells (loud): one or more
//     formula-leading cells served in a CSV response.
//     Hits counts formula cells; only leading-character
//     classes are recorded.
//   - csvguard_export_no_formula (quiet): CSV export
//     served with no formula-leading cells — inventoried
//     coverage.
//
// A CSV response is recognised by a text/csv content
// type, a .csv path, or body shape (multiple
// comma-separated lines under a header-ish first line).
// Plain negative numbers (-5, -5.5) are numbers, not
// formulas, and are not flagged. Cell contents are never
// stored or printed. Signals, not findings: a formula
// cell may be a deliberate first-party report formula.
package csvguard

import (
	"encoding/csv"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictFormulaCells    = "csvguard_formula_cells"
	VerdictExportNoFormula = "csvguard_export_no_formula"
)

// maxBodyScan bounds the CSV scanned per response.
const maxBodyScan = 256 * 1024

// numberRe is a plain spreadsheet number behind a sign:
// decimal, thousands separators, scientific notation and a
// percent suffix are values, not formulas (hardening
// 2026-12-16: -5e-3 and -1,000 were flagged).
var numberRe = regexp.MustCompile(
	`^(?:[0-9][0-9,]*(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?%?$`)

// Entry is one aggregated csvguard signal. Leading holds
// leading-character classes only — never cell contents.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Leading    []string
}

// Detail renders the human sentence for the entry. It
// never contains cell contents.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	if e.Verdict == VerdictFormulaCells {
		return fmt.Sprintf("%s %s served a CSV export with %d formula-leading cell(s) (leading classes: %s) — spreadsheet formula-injection shape if any cell is attacker-controlled; identities %s, statuses %v — signal only: first-party report formulas may be deliberate; fix if not: prefix cells starting with = + - @ tab or CR with an apostrophe (or strip the leading character) on export",
			e.Method, e.Template, e.Hits, strings.Join(e.Leading, ", "), ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s served a CSV export with no formula-leading cells; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, e.Hits, ids, e.Statuses)
}

// Analyze inventories CSV export shapes in recorded
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		leading    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, leading string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				leading:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		if leading != "" {
			g.leading[leading] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !isCSV(ex, page, body) {
			continue
		}
		template := templateOf(ex.URL)
		formula := 0
		for _, row := range csvRows(body) {
			for _, cell := range row {
				if class, ok := formulaClass(cell); ok {
					formula++
					add(ex, template, VerdictFormulaCells, true, class)
				}
			}
		}
		if formula == 0 {
			add(ex, template, VerdictExportNoFormula, false, "")
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Leading = sortedKeys(g.leading)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// isCSV recognises a CSV response by content type, .csv
// path, or body shape.
func isCSV(ex models.Exchange, page *url.URL, body string) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type"); ok {
		// The media-type essence decides: a parameter
		// mentioning text/csv, or text/csvx, is not a
		// CSV export (hardening 2026-12-16).
		essence, _, _ := strings.Cut(ct, ";")
		switch strings.ToLower(strings.TrimSpace(essence)) {
		case "text/csv", "application/csv",
			"text/x-csv", "application/x-csv",
			"application/vnd.ms-excel",
			"text/comma-separated-values",
			"text/tab-separated-values":
			return true
		}
	}
	// .csv path spellings: trailing slash and matrix
	// parameters still name the export (wave 39).
	path := strings.ToLower(page.Path)
	path = strings.TrimSuffix(path, "/")
	if i := strings.Index(path, ";"); i >= 0 {
		path = path[:i]
	}
	if strings.HasSuffix(path, ".csv") {
		return true
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || strings.HasPrefix(trimmed, "<") ||
		strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	lines := []string{}
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimRight(line, "\r"))
		}
	}
	if len(lines) < 2 {
		return false
	}
	// Delimiter by header shape: comma, semicolon
	// (European Excel) or tab (TSV) exports all count
	// (wave 39).
	delim := byte(0)
	for _, cand := range []byte{',', ';', '\t'} {
		if strings.ContainsRune(lines[0], rune(cand)) {
			delim = cand
			break
		}
	}
	if delim == 0 {
		return false
	}
	// Header-ish first line: mostly letters, digits,
	// underscores, spaces and the delimiter.
	header := lines[0]
	letters := 0
	for _, r := range header {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			letters++
		case r >= '0' && r <= '9' || r == '_' || r == ' ' ||
			r == rune(delim) || r == '"' || r == '-' || r == '.':
		default:
			return false
		}
	}
	if letters == 0 {
		return false
	}
	delimLines := 0
	for _, line := range lines {
		if strings.ContainsRune(line, rune(delim)) {
			delimLines++
		}
	}
	return delimLines*2 > len(lines)
}

// csvRows parses CSV rows, tolerating ragged and lazily
// quoted input; falls back to naive line/comma splitting.
func csvRows(body string) [][]string {
	reader := csv.NewReader(strings.NewReader(body))
	// Semicolon-delimited exports (European Excel) parse
	// with ';' when the header line carries no comma;
	// otherwise a formula cell hides inside a comma cell
	// (hardening 2026-12-16).
	if first, _, _ := strings.Cut(body, "\n"); strings.Contains(first, ";") &&
		!strings.Contains(first, ",") {
		reader.Comma = ';'
	} else if first, _, _ := strings.Cut(body, "\n"); strings.Contains(first, "\t") &&
		!strings.Contains(first, ",") && !strings.Contains(first, ";") {
		reader.Comma = '\t'
	}
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.TrimLeadingSpace = false
	if rows, err := reader.ReadAll(); err == nil && len(rows) > 0 {
		return rows
	}
	rows := [][]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, ","))
	}
	return rows
}

// formulaClass reports whether a cell is formula-leading
// and its leading-character class. Plain signed numbers
// are not formulas.
func formulaClass(cell string) (string, bool) {
	s := cell
	// Optional BOM (file start) and surrounding quote left
	// by naive splitting, in either order.
	s = strings.TrimPrefix(s, "\ufeff")
	s = strings.TrimPrefix(s, "\"")
	s = strings.TrimPrefix(s, "\ufeff")
	// Mixed space/tab/CR prefixes are all trimmed by
	// spreadsheets before the formula leader is read, in
	// any order (hardening 2026-12-16: " \t=2+5" and
	// "  \r=2+5" slipped through). The first tab/CR in
	// the run names the class, as before.
	prefixClass := ""
	rest := s
	for len(rest) > 0 {
		if strings.HasPrefix(rest, "\ufeff") {
			rest = rest[len("\ufeff"):]
			continue
		}
		switch rest[0] {
		case ' ':
		case '\t':
			if prefixClass == "" {
				prefixClass = "tab"
			}
		case '\r':
			if prefixClass == "" {
				prefixClass = "carriage-return"
			}
		default:
			goto prefixed
		}
		rest = rest[1:]
	}
prefixed:
	if rest == "" {
		return "", false
	}
	class, ok := formulaCore(rest)
	if ok && prefixClass != "" {
		return prefixClass, true
	}
	return class, ok
}

// formulaCore classifies a cell whose first character is
// the possible formula leader.
func formulaCore(rest string) (string, bool) {
	switch rest[0] {
	case '=':
		// Spreadsheets accept "= 2+5" (space after the
		// equals) as a formula too (coverage review
		// 2026-12-13), and a sign chain behind the equals
		// ("=+2+5", "=-A1", "=@SUM(A1)", wave 39). A bare
		// signed number or name ("=+5", "=+alice") is not
		// flagged, matching the +/- rules below.
		body := strings.TrimLeft(rest[1:], " \t")
		if body != "" && (body[0] == '+' || body[0] == '-' ||
			body[0] == '@') {
			inner := strings.TrimLeft(body[1:], " \t")
			if inner != "" && (isAlphaNum(inner[0]) || inner[0] == '(') &&
				(strings.ContainsAny(inner, "+-*/^&(),") ||
					isCellRef(inner)) {
				return "equals", true
			}
			return "", false
		}
		if body != "" && (isAlphaNum(body[0]) || body[0] == '(') &&
			(strings.ContainsAny(body, "+-*/^&(),") || isLetter(body[0])) {
			return "equals", true
		}
	case '+', '-':
		body := strings.TrimSpace(rest[1:])
		class := "plus"
		if rest[0] == '-' {
			class = "minus"
		}
		if body == "" || numberRe.MatchString(body) {
			return "", false
		}
		if (isAlphaNum(body[0]) || body[0] == '(') &&
			(strings.ContainsAny(body, "+-*/^(),") || isCellRef(body)) {
			return class, true
		}
	case '@':
		body := rest[1:]
		if body != "" && isLetter(body[0]) &&
			strings.ContainsAny(body, "(+-*/") {
			return "at", true
		}
	}
	return "", false
}

// isCellRef reports whether body is a bare spreadsheet
// cell reference (A1, AA100): "+A1" and "-B2" evaluate as
// formulas, while "+alice" is a name (wave 39).
func isCellRef(body string) bool {
	i := 0
	for i < len(body) && isLetter(body[i]) {
		i++
	}
	if i == 0 || i > 3 || i == len(body) {
		return false
	}
	for j := i; j < len(body); j++ {
		if body[j] < '0' || body[j] > '9' {
			return false
		}
	}
	return true
}

func isLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isAlphaNum(b byte) bool {
	return isLetter(b) || b >= '0' && b <= '9'
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// normalizeLabel strips control characters (detail-line
// injection) and surrounding padding from an identity
// label so padding variants aggregate together.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it, so padded
// spellings aggregate and cannot inject detail lines.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}
