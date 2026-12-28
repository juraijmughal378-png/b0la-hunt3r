// Package documentdomain inventories document.domain
// assignment and read shapes in recorded HTML/JS bodies.
//
// Why it matters: assigning document.domain relaxes the
// same-origin policy — a page on app.example.test that
// sets document.domain to the registrable domain grants
// every sibling subdomain script access to its DOM, so
// the weakest subdomain (a forgotten marketing page, a
// taken-over dangling subdomain) becomes a route into
// the authenticated app. The setter is deprecated and
// Origin-Agent-Cluster disables it, but legacy code
// still ships it. Reading document.domain relaxes
// nothing and is quiet inventory.
//
// Verdicts:
//   - documentdomain_assignment (loud): document.domain
//     assigned (also window./self.document.domain,
//     bracket form document['domain'], and +=).
//   - documentdomain_read (quiet): document.domain read
//     or compared, never assigned in that occurrence.
//
// Shapes carry "assignment:literal"/"assignment:expression"
// or "read:comparison"/"read:plain" only — the assigned
// domain value is never recorded. Only executable JS is
// scanned (wave 39, the shared lex.go surface): matches
// inside comments, strings, regex literals, prose,
// non-JS script blocks and template content stay quiet,
// as do lookalike objects (config.document.domain).
// Signals, not findings: assignment to the page's own
// host relaxes nothing; confirm in a browser before
// acting.
package documentdomain

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictAssignment = "documentdomain_assignment"
	VerdictRead       = "documentdomain_read"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// occurrenceRe finds document.domain in dot or bracket
// form; the suffix is classified by hand because RE2
// has no lookahead to separate "=" from "==". Matching
// is case-sensitive (JavaScript identifiers are: Document
// is the constructor, DOCUMENT another name) and comments
// between tokens count as the whitespace they are.
var occurrenceRe = regexp.MustCompile(
	"\\bdocument(?:\\s|/\\*.*?\\*/|//[^\\n]*(?:\\n|$))*(?:\\.(?:\\s|/\\*.*?\\*/|//[^\\n]*(?:\\n|$))*domain\\b|\\[\\s*(?:'domain'|\"domain\"|`domain`)\\s*\\])")

// jsEscapeRe matches \uXXXX and \u{...} escapes, valid in
// JS identifiers (document.dom\u0061in) and strings.
var jsEscapeRe = regexp.MustCompile(`\\u(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4}))`)

// Entry is one aggregated documentdomain signal. Shapes
// carries category only — never the assigned value.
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
	if e.Verdict == VerdictAssignment {
		return fmt.Sprintf("%s %s assigns document.domain (%s) — same-origin relaxation: sibling subdomains gain script access to this page's DOM; %d hit(s), identities %s, statuses %v — signal only: assignment to the page's own host relaxes nothing; fix if confirmed: remove the assignment and use postMessage with origin checks (or Origin-Agent-Cluster)",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s reads document.domain without assigning it (%s) — no relaxation; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories document.domain shapes in served
// bodies, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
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
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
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
		// Keyword prefilter before lexing: an escaped
		// spelling (docu\u006dent) carries no literal
		// "document", so escapes pass the gate too.
		if !strings.Contains(body, "document") &&
			!strings.Contains(body, `\u`) {
			continue
		}
		template := templateOf(ex.URL)
		for _, snippet := range extractJS(body) {
			code, literals := lexJS(snippet)
			if !strings.Contains(code, "document") {
				continue
			}
			for _, loc := range occurrenceRe.FindAllStringIndex(code, -1) {
				if !identifierBoundary(code, loc) ||
					!qualifiedDocument(code, loc[0]) {
					continue
				}
				verdict, loud, shape := classifySuffix(code[loc[1]:])
				add(ex, template, verdict, loud, shape)
			}
			for _, shape := range reflectDomainShapes(code, literals) {
				add(ex, template, VerdictAssignment, true, shape)
			}
			for _, shape := range objectAssignShapes(code, literals) {
				add(ex, template, VerdictAssignment, true, shape)
			}
		}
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

// qualifiedDocument reports whether the document at start
// is the page document: bare, or qualified by a window
// global (window/self/globalThis/top/parent/frames/this/
// opener/contentWindow, frames[N] included). A lookalike
// object (config.document.domain) is another object's
// property and stays quiet (wave 39).
func qualifiedDocument(code string, start int) bool {
	prefix := strings.TrimRight(code[:start], " \t\r\n\f\v")
	if !strings.HasSuffix(prefix, ".") {
		return true
	}
	prefix = strings.TrimRight(prefix[:len(prefix)-1], " \t\r\n\f\v")
	if strings.HasSuffix(prefix, "]") {
		open := strings.LastIndex(prefix, "[")
		if open < 0 {
			return false
		}
		prefix = strings.TrimRight(prefix[:open], " \t\r\n\f\v")
	}
	i := len(prefix)
	for i > 0 {
		c := prefix[i-1]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '$' || c == '_' {
			i--
			continue
		}
		break
	}
	switch prefix[i:] {
	case "window", "self", "globalThis", "top", "parent",
		"frames", "this", "opener", "contentWindow":
		return true
	}
	return false
}

// classifySuffix judges what follows one document.domain
// occurrence: assignment (loud) versus read/comparison.
func classifySuffix(rest string) (verdict string, loud bool, shape string) {
	s := stripLeadingSpaceAndComments(rest)
	for _, op := range []string{"**=", "<<=", ">>=", ">>>=",
		"+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=",
		"&&=", "||=", "??="} {
		if strings.HasPrefix(s, op) {
			return VerdictAssignment, true,
				"assignment:" + rhsKind(s[len(op):])
		}
	}
	switch {
	case strings.HasPrefix(s, "=="), strings.HasPrefix(s, "!="),
		strings.HasPrefix(s, "<="), strings.HasPrefix(s, ">="):
		return VerdictRead, false, "read:comparison"
	case strings.HasPrefix(s, "=") && !strings.HasPrefix(s, "=>"):
		return VerdictAssignment, true, "assignment:" + rhsKind(s[1:])
	default:
		return VerdictRead, false, "read:plain"
	}
}

// rhsKind categorises an assignment right-hand side
// without recording it.
func rhsKind(rhs string) string {
	s := stripLeadingSpaceAndComments(rhs)
	if s != "" && (s[0] == '\'' || s[0] == '"' || s[0] == '`' ||
		s[0] == '\x01') { // \x01: lexed literal placeholder
		return "literal"
	}
	return "expression"
}

// decodeIdentifierEscapes rewrites \uXXXX / \u{...}
// escapes that decode to an identifier letter, $ or _
// into that character, so escaped spellings of document
// and domain are recognised. Escapes decoding to
// punctuation are left alone: document\u002edomain is
// not member access and must not be manufactured.
func decodeIdentifierEscapes(body string) string {
	return jsEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		sub := jsEscapeRe.FindStringSubmatch(m)
		hex := sub[1]
		if hex == "" {
			hex = sub[2]
		}
		n, err := strconv.ParseInt(hex, 16, 32)
		if err != nil || n > 0x10FFFF {
			return m
		}
		r := rune(n)
		if unicode.IsLetter(r) && r < 128 || r == '$' || r == '_' {
			return string(r)
		}
		return m
	})
}

// identifierBoundary rejects matches glued to a larger JS
// identifier by a character RE2's ASCII \b does not treat
// as a word character ($document, \u00e9document,
// document.domain$, document.domain\u00e9).
func identifierBoundary(body string, loc []int) bool {
	if loc[0] > 0 {
		r, _ := utf8.DecodeLastRuneInString(body[:loc[0]])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '$' || r == '_' {
			return false
		}
	}
	occ := body[loc[0]:loc[1]]
	if !strings.Contains(occ, "[") && loc[1] < len(body) {
		r, _ := utf8.DecodeRuneInString(body[loc[1]:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '$' || r == '_' {
			return false
		}
	}
	return true
}

// stripLeadingSpaceAndComments removes JS whitespace and
// comments from the front of s.
func stripLeadingSpaceAndComments(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\r\n\f\v")
		switch {
		case strings.HasPrefix(s, "/*"):
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return ""
			}
			s = s[2+end+2:]
		case strings.HasPrefix(s, "//"):
			end := strings.IndexByte(s, '\n')
			if end < 0 {
				return ""
			}
			s = s[end+1:]
		default:
			return s
		}
	}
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
