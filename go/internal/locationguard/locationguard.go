// Package locationguard inventories programmatic
// navigation shapes in recorded HTML/JS bodies:
// location.assign/replace calls and location.href /
// location assignments whose target is a string literal.
//
// Why it matters: script-driven navigation is where open
// redirects and scheme abuse hide. A literal
// javascript: or data: navigation target executes or
// renders attacker-shaped content in the page origin; an
// https page navigating to http hands the session to the
// network; and a hard-coded cross-origin destination is
// worth a human look beside the same-origin shapes.
//
// Verdicts:
//   - locationguard_script_scheme (loud): literal
//     javascript:/vbscript: target.
//   - locationguard_data_scheme (loud): literal data:
//     target.
//   - locationguard_http_downgrade (loud): https page,
//     literal http target.
//   - locationguard_cross_origin (quiet): literal target
//     on another host.
//   - locationguard_other_scheme (quiet): literal
//     non-http(s) scheme (mailto:, tel:, app links).
//   - locationguard_same_origin (quiet): literal
//     same-origin target — the ordinary shape.
//
// Literal targets only: a variable or interpolated
// template target is not inventoried, because its value
// is not in the recording. Target categories are
// recorded; target URLs and hosts never are. Signals,
// not findings: a literal javascript: target may be a
// bookmarklet-style helper the team shipped on purpose —
// a human confirms.
package locationguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictScriptScheme  = "locationguard_script_scheme"
	VerdictDataScheme    = "locationguard_data_scheme"
	VerdictHTTPDowngrade = "locationguard_http_downgrade"
	VerdictCrossOrigin   = "locationguard_cross_origin"
	VerdictOtherScheme   = "locationguard_other_scheme"
	VerdictSameOrigin    = "locationguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated locationguard signal. Shapes carries
// category shapes only — never target URLs, hosts or
// argument values.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictScriptScheme:
		return fmt.Sprintf("%s %s navigates by script to a literal javascript:/vbscript: target (%s) — script-scheme navigation executes in the page origin; signal only: it may be a deliberate helper; fix if confirmed: navigate only to validated http(s) URLs; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDataScheme:
		return fmt.Sprintf("%s %s navigates by script to a literal data: target (%s) — data: navigation renders inline content outside the site's controls; signal only: a download/export helper may explain it; fix if confirmed: serve the content from an https URL instead; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page navigating by script to a literal http target (%s) — the session downgrades to cleartext; fix if confirmed: use the https target; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s navigates by script to a literal cross-origin target (%s) — inventoried beside the same-origin shapes; signal only: partner/SSO redirects look like this; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictOtherScheme:
		return fmt.Sprintf("%s %s navigates by script to a literal non-http(s) scheme target (%s) — inventoried beside the web shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s navigates by script to a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories script-navigation in served HTML/JS
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := strings.ToUpper(strings.TrimSpace(ex.Method))
			key := strings.Join([]string{method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			g.identities[ex.IdentityLabel] = true
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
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

// The navigation object may be bare location or a
// window/document/self/top/parent/globalThis prefix, in
// dot or bracket notation.
const locationObject = `(?:(?:window|document|self|top|parent|globalThis)\s*(?:\.\s*location|\[\s*["']location["']\s*\])|location)`

var (
	locationCallRe = regexp.MustCompile(`\b` + locationObject +
		`\s*(?:\.\s*(assign|replace)|\[\s*["'](assign|replace)["']\s*\])\s*\(`)
	locationHrefRe = regexp.MustCompile(`\b` + locationObject +
		`\s*(?:\.\s*href|\[\s*["']href["']\s*\])\s*=(?:[^=>]|$)`)
	locationBareRe = regexp.MustCompile(`\b` + locationObject +
		`\s*=(?:[^=>]|$)`)
)

// precededByMember reports whether the match at start is
// a member of some other object (foo.location, $location,
// foo?.location) rather than the navigation object.
func precededByMember(body string, start int) bool {
	for start > 0 && (body[start-1] == ' ' || body[start-1] == '\t') {
		start--
	}
	if start == 0 {
		return false
	}
	c := body[start-1]
	return c == '.' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// codeView returns the body with JS comments replaced by
// a space and identifier unicode escapes decoded, so
// location /*c*/ . assign and locatio\u006e.href scan as
// the code a JS engine runs. String literals are copied
// verbatim (parseLiteral decodes their escapes).
func codeView(body string) string {
	var b strings.Builder
	b.Grow(len(body))
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				i = len(body)
			} else {
				i += 2 + end + 2
			}
			b.WriteByte(' ')
		case c == '\'' || c == '"' || c == '`':
			quote := c
			b.WriteByte(c)
			i++
			for i < len(body) {
				b.WriteByte(body[i])
				if body[i] == '\\' && i+1 < len(body) {
					b.WriteByte(body[i+1])
					i += 2
					continue
				}
				if body[i] == quote {
					i++
					break
				}
				if quote != '`' && body[i] == '\n' {
					i++
					break
				}
				i++
			}
		case c == '\\' && i+1 < len(body) && body[i+1] == 'u':
			if r, n, ok := decodeUnicodeEscape(body[i:]); ok &&
				(r == '$' || r == '_' || r >= 0x80 ||
					('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
					('0' <= r && r <= '9')) {
				b.WriteRune(r)
				i += n
			} else {
				b.WriteByte(c)
				i++
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// decodeUnicodeEscape decodes a \uXXXX or \u{...} escape
// at the start of s, returning the rune and bytes used.
func decodeUnicodeEscape(s string) (rune, int, bool) {
	if len(s) >= 6 && s[2] != '{' {
		v := 0
		for _, c := range s[2:6] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		return rune(v), 6, true
	}
	if len(s) >= 5 && s[2] == '{' {
		end := strings.IndexByte(s, '}')
		if end < 0 || end > 10 {
			return 0, 0, false
		}
		v := 0
		for _, c := range s[3:end] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		if v > 0x10FFFF {
			return 0, 0, false
		}
		return rune(v), end + 1, true
	}
	return 0, 0, false
}

func hexDigit(c byte) (int, bool) {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0'), true
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// scan inventories one body. add records one hit.
func scan(rawBody string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	body := normalize20261230(normalize20261229b(normalize20261229(codeView(rawBody))))
	emit := func(kind, literal string) {
		target := targetKind(page, literal)
		shape := kind + ":" + target
		switch target {
		case "script-scheme":
			add(VerdictScriptScheme, true, shape)
		case "data-scheme":
			add(VerdictDataScheme, true, shape)
		case "http-downgrade":
			add(VerdictHTTPDowngrade, true, shape)
		case "cross-origin":
			add(VerdictCrossOrigin, false, shape)
		case "other-scheme":
			add(VerdictOtherScheme, false, shape)
		case "same-origin":
			add(VerdictSameOrigin, false, shape)
		}
		// "unparseable" literals are not inventoried.
	}
	for _, m := range locationCallRe.FindAllStringSubmatchIndex(body, -1) {
		if precededByMember(body, m[0]) {
			continue // foo.location.assign is not navigation
		}
		kind := ""
		if m[2] >= 0 {
			kind = body[m[2]:m[3]]
		} else {
			kind = body[m[4]:m[5]]
		}
		if literal, _, ok := parseLiteralExpr(body, m[1]); ok {
			emit(kind, literal)
		}
	}
	for _, re := range []*regexp.Regexp{locationHrefRe, locationBareRe} {
		kind := "href"
		if re == locationBareRe {
			kind = "location"
		}
		for _, m := range re.FindAllStringIndex(body, -1) {
			if precededByMember(body, m[0]) {
				continue // foo.location.href is not navigation
			}
			// The regex consumed one char past '=' (to
			// exclude == and =>); the literal search
			// starts just after '=' itself.
			eq := strings.Index(body[m[0]:m[1]], "=")
			if literal, _, ok := parseLiteralExpr(body, m[0]+eq+1); ok {
				emit(kind, literal)
			}
		}
	}
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away.
func targetKind(page *url.URL, literal string) string {
	// Browser URL cleanup: tab/LF/CR are removed anywhere,
	// leading/trailing C0 controls and space are stripped;
	// NBSP is not whitespace here and stays part of the URL.
	cleaned := perfReplacer1.
		Replace(strings.TrimFunc(literal, func(r rune) bool { return r <= ' ' }))
	cleaned = normalizeBackslashes(cleaned)
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return "script-scheme"
		}
	}
	if strings.HasPrefix(lower, "data:") {
		return "data-scheme"
	}
	ref, err := url.Parse(cleaned)
	if err != nil {
		// A reference whose would-be scheme contains
		// non-scheme characters (e.g. a leading NBSP,
		// which URL cleanup does not strip) is a
		// relative path to a browser, not a scheme.
		if i := strings.Index(cleaned, ":"); i > 0 &&
			!isSchemePrefix(cleaned[:i]) {
			return "same-origin"
		}
		return "unparseable"
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme"
	}
	resolved := page.ResolveReference(ref)
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") {
		return "http-downgrade"
	}
	if !strings.EqualFold(originHost(page), originHost(resolved)) {
		return "cross-origin"
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		return "cross-origin"
	}
	return "same-origin"
}

// isSchemePrefix reports whether s is a valid URL scheme.
func isSchemePrefix(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
		if letter || (i > 0 && (('0' <= c && c <= '9') ||
			c == '+' || c == '-' || c == '.')) {
			continue
		}
		return false
	}
	return s != ""
}

// normalizeBackslashes applies the special-scheme URL
// rule that backslashes are slashes: https:\\host and
// \\host name a (possibly cross-origin) authority, not a
// same-origin path.
func normalizeBackslashes(s string) string {
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "https:") || strings.HasPrefix(lower, "http:") {
		return strings.ReplaceAll(s, "\\", "/")
	}
	if len(s) >= 2 && (s[0] == '/' || s[0] == '\\') &&
		(s[1] == '/' || s[1] == '\\') {
		return "//" + strings.ReplaceAll(s[2:], "\\", "/")
	}
	if strings.HasPrefix(s, "\\") {
		return "/" + s[1:]
	}
	return s
}

// originHost is the lower-cased host with a default port
// stripped (leading zeros fold: :0443 is :443), so
// app.test and app.test:443 compare equal. One trailing
// root dot folds (app.test. is app.test to a browser); a
// double dot is an invalid host and stays distinct
// (lane AX 2026-12-30).
func originHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, "..") {
		host = strings.TrimSuffix(host, ".")
	}
	port := u.Port()
	if port == "" {
		return host
	}
	normalized := strings.TrimLeft(port, "0")
	if normalized == "" {
		normalized = "0"
	}
	if (strings.EqualFold(u.Scheme, "https") && normalized == "443") ||
		(strings.EqualFold(u.Scheme, "http") && normalized == "80") {
		return host
	}
	return host + ":" + normalized
}

// parseLiteral reads a JS string literal at or after i
// (skipping spaces). Only plain literals count: a
// template literal containing ${ is dynamic and rejected,
// as is any non-literal expression. Returns the value and
// the index just past the closing quote.
func parseLiteral(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			switch {
			case n == 'n':
				b.WriteByte('\n')
				i += 2
			case n == 'r':
				b.WriteByte('\r')
				i += 2
			case n == 't':
				b.WriteByte('\t')
				i += 2
			case n == '\n' || n == '\r':
				i += 2 // line continuation
			case n == 'u':
				if r, used, ok := decodeUnicodeEscape(s[i:]); ok {
					b.WriteRune(r)
					i += used
				} else {
					b.WriteByte(n)
					i += 2
				}
			case n == 'x' && i+3 < len(s):
				hi, ok1 := hexDigit(s[i+2])
				lo, ok2 := hexDigit(s[i+3])
				if ok1 && ok2 {
					b.WriteByte(byte(hi*16 + lo))
					i += 4
				} else {
					b.WriteByte(n)
					i += 2
				}
			default:
				b.WriteByte(n)
				i += 2
			}
			continue
		}
		if quote != '`' && c == '\n' {
			return "", i, false
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// maxCallScan bounds one call's argument window.
const maxCallScan = 2000

// callWindow returns the text inside the parentheses that
// open at openIdx, respecting string literals and nesting,
// capped at maxCallScan bytes.
func callWindow(s string, openIdx int) string {
	depth := 0
	i := openIdx
	for i < len(s) && i-openIdx <= maxCallScan {
		c := s[i]
		switch c {
		case '\'', '"', '`':
			_, end, ok := parseLiteral(s, i)
			if !ok {
				// Dynamic template or broken string:
				// step over the quote and keep scanning.
				i++
				continue
			}
			i = end
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		}
		i++
	}
	end := openIdx + 1 + maxCallScan
	if end > len(s) {
		end = len(s)
	}
	if openIdx+1 > end {
		return ""
	}
	return s[openIdx+1 : end]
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
