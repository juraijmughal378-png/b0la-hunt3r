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
	"unicode"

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
	`^(?:[0-9][0-9,]*(?:\.[0-9]*)?|\.[0-9]+|[0-9]{1,3}(?:\.[0-9]{3})+(?:,[0-9]+)?)(?:[eE][+-]?[0-9]+)?%?$`)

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
	// Scrub every rendered field (wave-9 review
	// 2026-12-26): a hand-built entry must not leak a
	// secret-shaped method/template/identity/leading
	// class or inflate counts.
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplateReview(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = cleanStatusesReview(e.Statuses)
	seenID := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if c := normalizeLabel(id); c != "" && !seenID[c] {
			seenID[c] = true
			cleanIDs = append(cleanIDs, c)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	cleanLeading := []string{}
	seenLeading := map[string]bool{}
	for _, class := range e.Leading {
		if c := scrubShapeReview(class); !seenLeading[c] {
			seenLeading[c] = true
			cleanLeading = append(cleanLeading, c)
			if len(cleanLeading) == 64 {
				break
			}
		}
	}
	e.Leading = cleanLeading
	ids := strings.Join(cleanIDs, ", ")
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
		key := strings.Join([]string{originKeyReview(ex.URL), method, template, verdict}, "\x00")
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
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
		// Excel's UTF-16 CSV export carries a BOM; decode
		// it or every formula cell hides behind NULs
		// (wave 12 AD). UTF-16 without a BOM (strict
		// alternating-NUL pattern) and a UTF-8 BOM hide
		// the export from shape recognition the same way
		// (wave 41 CU).
		body = decodeUTF32(body)
		body = decodeUTF16(body)
		body = strings.TrimPrefix(body, "\ufeff")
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
	// Duplicate Content-Type records are judged each:
	// which duplicate a stack reads is stack-dependent
	// (wave 12 AD).
	for _, ct := range models.HeaderValues(ex.ResponseHeaders, "Content-Type") {
		// The media-type essence decides: a parameter
		// mentioning text/csv, or text/csvx, is not a
		// CSV export (hardening 2026-12-16).
		essence, _, _ := strings.Cut(ct, ";")
		// BOM/zero-width padding around the essence is
		// padding, as in contenttypeguard (wave 41 CU).
		essence = strings.Trim(essence, " \t\r\n\uFEFF\u200B")
		switch strings.ToLower(essence) {
		case "text/csv", "application/csv",
			"text/x-csv", "application/x-csv",
			"application/vnd.ms-excel",
			"text/comma-separated-values",
			"text/tab-separated-values":
			return true
		}
	}
	// .csv path spellings: trailing slashes and matrix
	// parameters still name the export (wave 39/12 AD).
	path := strings.ToLower(page.Path)
	path = strings.TrimRight(path, "/")
	if i := strings.Index(path, ";"); i >= 0 {
		path = path[:i]
	}
	if strings.HasSuffix(path, ".csv") ||
		strings.HasSuffix(path, ".tsv") {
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
	// (European Excel), tab (TSV) or pipe exports all
	// count (wave 39/12 AD); the majority delimiter
	// outside quotes in the header wins.
	delim := pickDelimiter(lines[0])
	if delim == 0 {
		return false
	}
	// Header-ish first line: mostly letters (any script),
	// digits, underscores, spaces and the delimiter.
	// Characters inside a quoted header field are exempt:
	// "last, first";note is a semicolon header carrying a
	// comma, while an unquoted foreign delimiter
	// (name;note,extra) still rejects (wave 12 AD).
	header := lines[0]
	letters := 0
	inQuotes := false
	for _, r := range header {
		if r == '"' {
			inQuotes = !inQuotes
			continue
		}
		if inQuotes {
			if unicode.IsLetter(r) {
				letters++
			}
			continue
		}
		switch {
		case unicode.IsLetter(r):
			letters++
		case r >= '0' && r <= '9' || r == '_' || r == ' ' ||
			r == rune(delim) || r == '-' || r == '.' ||
			// Common header punctuation ("price (usd)",
			// "email (work)") and a formula leader in a
			// header cell must not blind shape
			// recognition (wave 41 CU). $/% stay rejected:
			// a prior FP guard pins "note$field" as prose.
			r == '(' || r == ')' ||
			r == '/' || r == ':' || r == '#' || r == '\'' ||
			r == '[' || r == ']' || r == '=' || r == '+' ||
			r == '@':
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
	// Semicolon/tab/pipe-delimited exports parse with
	// their delimiter — the majority one outside quotes
	// in the header line, so a quoted comma in a
	// semicolon header ("last, first";note) cannot flip
	// the parse and hide a formula cell inside a comma
	// cell (hardening 2026-12-16, wave 12 AD). Leading
	// blank lines are skipped: judging the empty first
	// line defaulted to comma and hid every formula in
	// a semicolon export (wave 41 CU).
	first := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) != "" {
			first = line
			break
		}
	}
	delim := pickDelimiter(first)
	if delim != 0 && delim != ',' {
		reader.Comma = rune(delim)
	}
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.TrimLeadingSpace = false
	if rows, err := reader.ReadAll(); err == nil && len(rows) > 0 {
		return rows
	}
	rows := [][]string{}
	sep := ","
	if delim != 0 {
		sep = string(delim)
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, sep))
	}
	return rows
}

// pickDelimiter returns the majority delimiter outside
// quotes in a header line (comma wins ties, preserving
// the historical precedence), or 0 for none.
func pickDelimiter(line string) byte {
	counts := map[byte]int{}
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			if inQuotes && i+1 < len(line) && line[i+1] == '"' {
				i++ // doubled quote inside a quoted field
			} else {
				inQuotes = !inQuotes
			}
		case ',', ';', '\t', '|':
			if !inQuotes {
				counts[line[i]]++
			}
		}
	}
	best, bestCount := byte(0), 0
	for _, cand := range []byte{',', ';', '\t', '|'} {
		if counts[cand] > bestCount {
			best, bestCount = cand, counts[cand]
		}
	}
	return best
}

// decodeUTF16 decodes a UTF-16LE/BE body (Excel's
// Unicode CSV export), with a BOM or with the strict
// alternating-NUL pattern of BOM-less UTF-16 text
// (wave 41 CU, aligned with contenttypeguard); anything
// else is returned unchanged.
func decodeUTF16(body string) string {
	var littleEndian bool
	switch {
	case strings.HasPrefix(body, "\xff\xfe"):
		littleEndian, body = true, body[2:]
	case strings.HasPrefix(body, "\xfe\xff"):
		body = body[2:]
	case isUTF16NoBOM(body, true):
		littleEndian = true
	case isUTF16NoBOM(body, false):
	default:
		return body
	}
	var b strings.Builder
	b.Grow(len(body) / 2)
	for i := 0; i+1 < len(body); i += 2 {
		var unit uint16
		if littleEndian {
			unit = uint16(body[i]) | uint16(body[i+1])<<8
		} else {
			unit = uint16(body[i])<<8 | uint16(body[i+1])
		}
		if unit >= 0xD800 && unit <= 0xDFFF {
			continue
		}
		b.WriteRune(rune(unit))
	}
	return b.String()
}

// decodeUTF32 decodes a UTF-32LE/BE body carrying its
// BOM (2026-12-29c); anything else is returned
// unchanged. It runs before decodeUTF16, whose LE BOM
// is a prefix of the UTF-32LE BOM.
func decodeUTF32(body string) string {
	var littleEndian bool
	switch {
	case strings.HasPrefix(body, "\xff\xfe\x00\x00"):
		littleEndian, body = true, body[4:]
	case strings.HasPrefix(body, "\x00\x00\xfe\xff"):
		body = body[4:]
	default:
		return body
	}
	var b strings.Builder
	b.Grow(len(body) / 4)
	for i := 0; i+3 < len(body); i += 4 {
		var unit uint32
		if littleEndian {
			unit = uint32(body[i]) | uint32(body[i+1])<<8 |
				uint32(body[i+2])<<16 | uint32(body[i+3])<<24
		} else {
			unit = uint32(body[i])<<24 | uint32(body[i+1])<<16 |
				uint32(body[i+2])<<8 | uint32(body[i+3])
		}
		if unit > 0x10FFFF || unit >= 0xD800 && unit <= 0xDFFF {
			continue
		}
		b.WriteRune(rune(unit))
	}
	return b.String()
}

// isUTF16NoBOM reports the alternating-NUL pattern of
// UTF-16 text without a BOM: printable ASCII in one byte
// lane, NUL in the other, for the first pairs.
func isUTF16NoBOM(body string, littleEndian bool) bool {
	if len(body) < 8 {
		return false
	}
	for i := 0; i < 8; i += 2 {
		lo, hi := body[i], body[i+1]
		if !littleEndian {
			lo, hi = hi, lo
		}
		if hi != 0 || lo < 0x09 || lo > 0x7e {
			return false
		}
	}
	return true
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
		case ' ', '\n', '\v', '\f':
			// LF/VT/FF in the prefix run are trimmed with
			// the rest (wave 41 CU: "\r\n=2+5" hid behind
			// the LF after the CR).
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
		// 2026-12-13), a sign chain behind the equals
		// ("=+2+5", "=-A1", "=@SUM(A1)", wave 39; repeated
		// signs "=--A1", wave 12 AD), and quoted/bracketed
		// references ("='My Sheet'!A1", `="a"&A1`,
		// "=[Book1]Sheet1!A1"). A bare signed number or
		// name ("=+5", "=+alice", "=--alice") is not
		// flagged, matching the +/- rules below.
		body := strings.TrimLeft(rest[1:], " \t")
		if body == "" || isParenNumber(body) {
			return "", false
		}
		if ddePipe(body) {
			return "equals", true
		}
		inner, signs := body, 0
		for inner != "" && (inner[0] == '+' || inner[0] == '-' ||
			inner[0] == '@') {
			signs++
			inner = strings.TrimLeft(inner[1:], " \t")
		}
		if signs > 0 {
			if inner != "" && formulaOperand(inner) {
				return "equals", true
			}
			return "", false
		}
		if isCellRef(body) || isSheetRef(body) || quotedRef(body) {
			return "equals", true
		}
		// Review 2026-12-28b: comparison-only formulas
		// ("=2>1", "+2<>1") carry no arithmetic operator.
		if (isAlphaNum(body[0]) || body[0] == '(' || refLed(body)) &&
			(strings.ContainsAny(body, "+-*/^&(),<>=") || isLetter(body[0])) {
			return "equals", true
		}
	case '+', '-':
		body := strings.TrimSpace(rest[1:])
		class := "plus"
		if rest[0] == '-' {
			class = "minus"
		}
		if body == "" || numberRe.MatchString(body) ||
			isParenNumber(body) {
			return "", false
		}
		if ddePipe(body) {
			return class, true
		}
		if isCellRef(body) || isSheetRef(body) || quotedRef(body) {
			return class, true
		}
		if (isAlphaNum(body[0]) || body[0] == '(' || refLed(body)) &&
			// Review 2026-12-28: DDE pipe payloads
			// (+cmd|'calc'!A0) carry no arithmetic
			// operator, only the pipe.
			strings.ContainsAny(body, "+-*/^(),|<>=") {
			return class, true
		}
	case '@':
		body := rest[1:]
		// Implicit intersection: a bare @A1 / @Sheet1!A1
		// evaluates too (wave 41 CU).
		if isCellRef(body) || isSheetRef(body) {
			return "at", true
		}
		if body != "" && (isLetter(body[0]) || refLed(body)) &&
			strings.ContainsAny(body, "(+-*/|") {
			return "at", true
		}
	}
	return "", false
}

// formulaOperand reports whether the operand behind an
// equals sign chain is formula-shaped: an operator/call
// expression, a cell/sheet reference, or a quoted
// reference — not a bare number or name.
func formulaOperand(inner string) bool {
	if isParenNumber(inner) {
		return false
	}
	if isCellRef(inner) || isSheetRef(inner) || quotedRef(inner) {
		return true
	}
	return (isAlphaNum(inner[0]) || inner[0] == '(' || refLed(inner)) &&
		strings.ContainsAny(inner, "+-*/^&(),<>=")
}

// refLed reports whether body opens with an absolute
// ($A$1) or bracketed external ([Book1]Sheet1!A1)
// reference, so an operator expression led by one
// ("=$A$1+B1", "=[Book1]Sheet1!A1+B1") is recognised
// even though '$'/'[' are not alphanumeric
// (hardening 2026-12-29). A bare "$5" or "[draft]"
// is not a reference and does not qualify.
func refLed(body string) bool {
	if body == "" {
		return false
	}
	if body[0] == '$' {
		_, ok := scanCellRef(body)
		return ok
	}
	if body[0] != '[' {
		return false
	}
	end := strings.IndexByte(body, ']')
	if end < 0 {
		return false
	}
	rest := body[end+1:]
	bang := strings.IndexByte(rest, '!')
	if bang <= 0 {
		return false
	}
	for j := 0; j < bang; j++ {
		if !isLetter(rest[j]) && !(rest[j] >= '0' && rest[j] <= '9') &&
			rest[j] != '_' && rest[j] != '.' {
			return false
		}
	}
	_, ok := scanCellRef(rest[bang+1:])
	return ok
}

// isParenNumber reports a parenthesised plain number
// ("(5)", "(1,000.50)") — an accounting value behind a
// sign/equals, not a formula (wave 41 CU).
func isParenNumber(body string) bool {
	if len(body) < 3 || body[0] != '(' || body[len(body)-1] != ')' {
		return false
	}
	return numberRe.MatchString(strings.TrimSpace(body[1 : len(body)-1]))
}

// quotedRef reports a quoted sheet reference
// ('My Sheet'!A1), a string literal continued by an
// operator ("a"&A1), or a bracketed external reference
// ([Book1]Sheet1!A1). A bare quoted constant ("a+b",
// 'a+b') is not a reference (wave 12 AD).
func quotedRef(body string) bool {
	if body == "" {
		return false
	}
	if body[0] == '[' {
		return isSheetRef(body)
	}
	if body[0] != '\'' && body[0] != '"' {
		return false
	}
	quote := body[0]
	for i := 1; i < len(body); i++ {
		if body[i] != quote {
			continue
		}
		if i+1 < len(body) && body[i+1] == quote {
			i++ // doubled quote inside the quoted part
			continue
		}
		rest := strings.TrimSpace(body[i+1:])
		if rest == "" {
			return false
		}
		if quote == '\'' {
			return len(rest) > 1 && rest[0] == '!' &&
				(isLetter(rest[1]) || rest[1] == '$')
		}
		return strings.ContainsRune("+-*/^&<>=(),", rune(rest[0]))
	}
	return false
}

// isSheetRef reports a sheet-qualified reference
// (Sheet1!A1, Sheet1!$A$1, [Book1]Sheet1!A1:B2). The
// part after '!' must be a cell reference/range, so
// "+hello!world" stays text (wave 12 AD).
func isSheetRef(body string) bool {
	i := strings.Index(body, "!")
	if i <= 0 || !isCellRef(body[i+1:]) {
		return false
	}
	left := body[:i]
	hasLetter := false
	for j := 0; j < len(left); j++ {
		switch {
		case isLetter(left[j]):
			hasLetter = true
		case left[j] >= '0' && left[j] <= '9' ||
			left[j] == '_' || left[j] == '.' ||
			left[j] == '[' || left[j] == ']':
		default:
			return false
		}
	}
	return hasLetter
}

// isCellRef reports whether body is a bare spreadsheet
// cell reference or range (A1, AA100, $A$1, A1:B2):
// "+A1" and "-B2" evaluate as formulas, while "+alice"
// is a name (wave 39/12 AD).
func isCellRef(body string) bool {
	n, ok := scanCellRef(body)
	if !ok {
		return false
	}
	if n == len(body) {
		return true
	}
	if body[n] != ':' {
		return false
	}
	m, ok := scanCellRef(body[n+1:])
	return ok && n+1+m == len(body)
}

// scanCellRef scans [$]letters[$]digits at the start of
// s, returning bytes consumed.
func scanCellRef(s string) (int, bool) {
	i := 0
	if i < len(s) && s[i] == '$' {
		i++
	}
	letters := 0
	for i < len(s) && isLetter(s[i]) {
		i++
		letters++
	}
	if letters == 0 || letters > 3 {
		return 0, false
	}
	if i < len(s) && s[i] == '$' {
		i++
	}
	digits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
		digits++
	}
	if digits == 0 {
		return 0, false
	}
	return i, true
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
		seg = stripControls(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, foldSegmentReview(seg))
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

// normalizeLabel folds identity padding: control and
// zero-width characters cannot split aggregation or
// inject detail lines; only the first field is kept
// (aligned with contenttypeguard, wave 12 AD).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return foldExtraRune(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	if secretShapeReview(label) || len([]rune(fields[0])) > 64 {
		return redactedHashReview(strings.Join(fields, " "))
	}
	return fields[0]
}

func normalizeMethod(method string) string {
	if secretShapeReview(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == 0x85 || r == 0xa0 ||
			r == 0x1680 || r >= 0x2000 && r <= 0x200d ||
			r == 0x2028 || r == 0x2029 || r == 0x202f ||
			r == 0x205f || r == 0x3000 || r == 0xfeff {
			return -1
		}
		return foldExtraRune(r)
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, s)
}

// ddePipe reports the legacy DDE pipe form |expr|
// behind a formula leader (=|5+5|, +|5+5|), which
// spreadsheet apps evaluate as a formula
// (2026-12-29b). A lone pipe with no closing pipe, or
// a pipe pair around plain text, is not a formula.
func ddePipe(body string) bool {
	if len(body) < 4 || body[0] != '|' {
		return false
	}
	end := strings.IndexByte(body[1:], '|')
	if end <= 0 {
		return false
	}
	inner := body[1 : 1+end]
	return strings.ContainsAny(inner, "+-*/") &&
		strings.ContainsAny(inner, "0123456789")
}
