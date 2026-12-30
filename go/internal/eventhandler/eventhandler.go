// Package eventhandler inventories inline on* event
// handler attributes in recorded HTML: which handlers a
// page wires directly in markup, and whether any of them
// reach for a dangerous sink. Handlers inside inline SVG
// are left to the svgguard module.
//
// Why it matters: inline handlers are the surface a
// strict Content-Security-Policy (no 'unsafe-inline')
// breaks first, so their count and kinds measure how far
// a page is from a deployable CSP. A handler that calls
// eval(), document.write() or assigns location turns any
// injection that reaches the attribute — or the values
// interpolated into it — straight into script execution
// or an open redirect.
//
// Verdicts:
//   - eventhandler_dangerous_handler (loud): inline
//     handler whose body calls eval(), document.write()
//     or assigns/navigates location to a script-scheme
//     or dynamic target. Ordinary navigation to a plain
//     literal (location.href='/home') is not dangerous.
//   - eventhandler_inline_handlers (quiet): ordinary
//     inline handlers, inventoried by kind — the CSP
//     'unsafe-inline' debt. A page with no inline
//     handlers produces no entry at all.
//
// Handler-name and sink categories are recorded; handler
// bodies never are. Only known event names count, so
// lookalike attributes (once=, data-onclick=) are not
// handlers, and handler-shaped text in comments,
// raw-text/template content or another attribute's
// value is inert. Signals, not findings: a first-party
// handler may legitimately navigate or evaluate its
// own code.
package eventhandler

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictDangerousHandler = "eventhandler_dangerous_handler"
	VerdictInlineHandlers   = "eventhandler_inline_handlers"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated eventhandler signal. Shapes
// carries "onclick:inline"/"onsubmit:dangerous:eval"
// style shapes only — never handler bodies.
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
	ids := reviewDetailIDs(e.Identities)
	shapes := strings.Join(reviewScrubNames(e.Shapes), ", ")
	method := normalizeMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	hits := reviewClampHits(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	if e.Verdict == VerdictDangerousHandler {
		return fmt.Sprintf("%s %s carries inline event handlers (%s) reaching eval/document.write/location — any injection reaching the attribute becomes script execution or navigation; %d hit(s), identities %s, statuses %v — signal only: confirm the handler is first-party and no user data is interpolated into it; fix if confirmed: move the handler to an external script and drop the sink",
			method, template, shapes, hits, ids, statuses)
	}
	if e.Verdict == VerdictInlineHandlers {
		return fmt.Sprintf("%s %s carries inline event handlers (%s) — CSP 'unsafe-inline' debt inventoried by kind; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
	return fmt.Sprintf("%s %s carries inline event handlers (%s); %d hit(s), identities %s, statuses %v — verdict not recognised, cannot be judged from the recording alone",
		method, template, shapes, hits, ids, statuses)
}

// Analyze inventories inline event-handler shapes in
// served HTML responses, loud first, then method,
// template and verdict. Hits count handler occurrences.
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
		key := strings.Join([]string{method, reviewOriginKey(ex.URL), template, verdict}, "\x00")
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		// Keyword prefilter: a handler attribute name
		// always contains "on".
		if !strings.Contains(lowerASCII(body), "on") {
			continue
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		for _, h := range scanHandlers(body) {
			if sink := dangerousSink(h.body); sink != "" {
				add(ex, template, VerdictDangerousHandler, true,
					h.name+":dangerous:"+sink)
			} else {
				add(ex, template, VerdictInlineHandlers, false,
					h.name+":inline")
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

type handler struct {
	name string
	body string
}

// scanHandlers returns the real inline handlers in an
// HTML body: known event attributes on opening tags,
// first duplicate wins, values entity-decoded.
// Handler-shaped text in comments, bogus comments,
// script/raw-text/RCDATA/template/noscript content,
// another attribute's value, or inline SVG (svgguard's
// surface, including an unclosed <svg>) is inert. An
// inert element's or script element's own handler is
// real and counts.
func scanHandlers(body string) []handler {
	lower := lowerASCII(body)
	var out []handler
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := commentEnd(body, i)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?') {
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		if i+2 < len(body) && body[i+1] == '/' &&
			!isASCIIAlpha(body[i+2]) && body[i+2] != '>' {
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		k := i + 1
		if k < len(body) && body[k] == '/' {
			k++
		}
		start := k
		if k >= len(body) || !isASCIIAlpha(body[k]) {
			i++ // tag open needs an ASCII letter
			continue
		}
		k = scanTagName(body, k)
		name := lower[start:k]
		end := tagEnd(body, k)
		if end >= len(body) {
			break
		}
		opening := body[i+1] != '/'
		attrsText := body[k:end]
		i = end + 1
		if !opening {
			continue
		}
		if name == "svg" {
			if !isSelfClosing(attrsText) {
				i = skipSVG(body, lower, i)
			}
			continue
		}
		attrs := parseAttrs(attrsText)
		// Deterministic handler order within a tag.
		names := make([]string, 0, len(attrs))
		for attr := range attrs {
			if isEventHandlerAttr(attr) {
				names = append(names, attr)
			}
		}
		sort.Strings(names)
		for _, attr := range names {
			out = append(out, handler{name: attr, body: attrs[attr]})
		}
		switch {
		case name == "script":
			close := scriptClose(lower, i)
			if close < 0 {
				i = len(body)
			} else {
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
		case isInertContent(name):
			i = skipInertContent(body, lower, i, name)
		}
	}
	return out
}

// commentEnd returns the index just past the HTML
// comment starting at body[i] (a "<!--"), or -1 when it
// is unterminated. Browsers also close a comment
// abruptly at <!--> and <!--->, and at the incorrect
// --!> close; markup after any of those is real markup
// (review 2026-12-29).
func commentEnd(body string, i int) int {
	rest := body[i+4:]
	if strings.HasPrefix(rest, ">") {
		return i + 5
	}
	if strings.HasPrefix(rest, "->") {
		return i + 6
	}
	end := strings.Index(rest, "-->")
	if bang := strings.Index(rest, "--!>"); bang >= 0 &&
		(end < 0 || bang < end) {
		return i + 4 + bang + 4
	}
	if end < 0 {
		return -1
	}
	return i + 4 + end + 3
}

// tagEnd returns the index of the > ending a tag whose
// attribute text starts at k, following the HTML
// attribute states: only a quote in before-value
// position opens a quoted value, so a quote inside an
// unquoted value (title=it's) or an attribute name is
// data and cannot swallow the rest of the tag (lane BH
// 2026-12-29).
func tagEnd(body string, k int) int {
	for i := k; i < len(body); {
		// Before attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i
		}
		if body[i] == '/' {
			if i+1 < len(body) && body[i+1] == '>' {
				return i + 1
			}
			i++ // stray slash: reconsume before a name
			continue
		}
		// Attribute name; a leading = is part of it.
		if body[i] == '=' {
			i++
		}
		for i < len(body) && !isHTMLSpace(body[i]) &&
			body[i] != '/' && body[i] != '>' && body[i] != '=' {
			i++
		}
		// After attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) || body[i] != '=' {
			continue
		}
		i++
		// Before attribute value.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i // missing value
		}
		if body[i] == '"' || body[i] == '\'' {
			q := body[i]
			i++
			for i < len(body) && body[i] != q {
				i++
			}
			if i < len(body) {
				i++
			}
			continue
		}
		// Unquoted value: quotes, = and / are data.
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
			i++
		}
	}
	return len(body)
}

// lowerASCII folds A-Z only, preserving byte length:
// HTML tag/attribute names fold ASCII case only, and
// strings.ToLower would rewrite a Kelvin sign (3 bytes)
// to k (1 byte) or invalid UTF-8 to U+FFFD, shifting
// every later index into the lowered copy (lane BH
// 2026-12-29).
func lowerASCII(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isASCIIAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// scanTagName consumes a tag name at k: the caller has
// checked an ASCII letter first, and the name then runs
// until HTML whitespace, / or > — script.foo and a_foo
// are unknown elements, not script/a (lane BH).
func scanTagName(body string, k int) int {
	for k < len(body) && !isHTMLSpace(body[k]) &&
		body[k] != '/' && body[k] != '>' {
		k++
	}
	return k
}

// isSelfClosing reports whether a foreign-content tag's
// attribute text ends in a self-closing slash (one
// glued to an unquoted value, width=10/, is value text
// in HTML, not a self-closing flag).
func isSelfClosing(attrsText string) bool {
	trimmed := strings.TrimRight(attrsText, " \t\n\f\r")
	if !strings.HasSuffix(trimmed, "/") {
		return false
	}
	if len(trimmed) == 1 {
		return true
	}
	prev := trimmed[len(trimmed)-2]
	return prev == ' ' || prev == '\t' || prev == '\n' ||
		prev == '"' || prev == '\''
}

// skipSVG returns the index just past the matching
// </svg> for content starting at i, nested <svg>
// counted; an unclosed svg runs to EOF.
func skipSVG(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := commentEnd(body, i)
			if end < 0 {
				return len(body)
			}
			i = end
			continue
		}
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		if k >= len(body) || !isASCIIAlpha(body[k]) {
			i++ // tag open needs an ASCII letter
			continue
		}
		k = scanTagName(body, k)
		name := lower[start:k]
		end := tagEnd(body, k)
		if end >= len(body) {
			return len(body)
		}
		if name == "svg" {
			if closing {
				depth--
				if depth == 0 {
					return end + 1
				}
			} else if !isSelfClosing(body[k:end]) {
				depth++
			}
		}
		i = end + 1
	}
	return i
}

// Dangerous-sink patterns, matched on the lexed handler
// body: comments, strings, template text and regex
// literals are inert, bracket/optional-chain/concat
// member access is normalised to dot form, and
// unicode-escaped identifiers are decoded. Matching is
// case-sensitive — JavaScript is: EVAL() and
// DOCUMENT.WRITE() are ordinary calls, not sinks.
// Review 2026-12-29: top/parent/opener/frames are
// window proxies too, and a qualifier chain
// (window.top, globalThis.window) reaches the same
// sink; boundaryBefore still keeps foo.top /
// window.foo spellings benign.
const sinkQualifier = `(?:(?:window|globalThis|self|top|parent|opener|frames)\s*\.\s*)*`

var (
	evalRe = regexp.MustCompile(sinkQualifier +
		`eval\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	indirectEvalRe = regexp.MustCompile(
		`\(\s*(?:0\s*,\s*)?` + sinkQualifier + `eval\s*\)\s*\(`)
	docWriteRe = regexp.MustCompile(sinkQualifier +
		`document\s*\.\s*(?:write|writeln)\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	locationAssignRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self|top|parent|opener|frames|document)\s*\.\s*)*` +
			`location(?:\s*\.\s*href)?\s*(\+?=)`)
	locationCallRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self|top|parent|opener|frames|document)\s*\.\s*)*` +
			`location\s*\.\s*(?:assign|replace)\s*\(`)
	placeholderRe  = regexp.MustCompile(`^\x01([0-9]+)\x02`)
	functionCtorRe = regexp.MustCompile(sinkQualifier +
		`Function\s*(?:\.\s*(?:call|apply)\s*)?(?:\(|\x01)`)
	// Review 2026-12-28b: a string literal first
	// argument to a timer is compiled like eval; a
	// function reference (no placeholder) is not. The
	// .call/.apply spellings carry the string as the
	// second argument (lane BP 2026-12-30).
	timerStringRe = regexp.MustCompile(sinkQualifier +
		`(?:setTimeout|setInterval)\s*(?:\(\s*(?:\(\s*)*|\.\s*call\s*\(\s*[^,()]+,\s*(?:\(\s*)*|\.\s*apply\s*\(\s*[^,()]+,\s*\[\s*)\x01`)
)

// dangerousSink classifies a handler body by the first
// dangerous sink it reaches, or "" for an ordinary
// handler. The body itself is never recorded.
func dangerousSink(body string) string {
	code, literals := lexJS(body)
	// Review 2026-12-28: the Function constructor
	// compiles code like eval, with or without new.
	for _, m := range functionCtorRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			return "function"
		}
	}
	for _, m := range timerStringRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			return "timer-string"
		}
	}
	for _, m := range evalRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			return "eval"
		}
	}
	for _, m := range indirectEvalRe.FindAllStringIndex(code, -1) {
		if m[0] == 0 || !isIdentByte(code[m[0]-1]) &&
			code[m[0]-1] != '.' && code[m[0]-1] != ')' &&
			code[m[0]-1] != ']' {
			return "eval"
		}
	}
	for _, m := range docWriteRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			return "document-write"
		}
	}
	for _, m := range locationAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		rest := code[m[1]:]
		if strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, ">") {
			continue // ==, === or =>, not assignment
		}
		if dangerousTarget(rest, literals, code[m[2]:m[3]] == "+=") {
			return "location"
		}
	}
	for _, m := range locationCallRe.FindAllStringIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		if dangerousTarget(code[m[1]:], literals, false) {
			return "location"
		}
	}
	return ""
}

// dangerousTarget reports whether a location assignment
// RHS / assign() argument is dangerous: a script-scheme
// literal, or anything dynamic (identifier, call,
// concatenation, interpolated template). A plain literal
// navigation target is ordinary (audit 2026-12-14); a
// plain literal appended with += is too.
func dangerousTarget(rest string, literals []string, appendOp bool) bool {
	rest = strings.TrimSpace(rest)
	// Parentheses around the target change nothing:
	// ('/home') is plain, ('/home'+x) is dynamic. The
	// matching closes are consumed below before the
	// continuation is judged (review 2026-12-29).
	depth := 0
	for strings.HasPrefix(rest, "(") {
		depth++
		rest = strings.TrimSpace(rest[1:])
	}
	m := placeholderRe.FindStringSubmatchIndex(rest)
	if m == nil {
		return true // dynamic target
	}
	value := literalValue(literals, rest[m[2]:m[3]])
	after := strings.TrimSpace(rest[m[1]:])
	for depth > 0 && strings.HasPrefix(after, ")") {
		depth--
		after = strings.TrimSpace(after[1:])
	}
	if depth > 0 {
		return true // unclosed grouping: not a plain literal
	}
	if after == "" || strings.HasPrefix(after, ";") ||
		strings.HasPrefix(after, ")") ||
		strings.HasPrefix(after, ",") ||
		strings.HasPrefix(after, "}") {
		// Single literal target.
		return !appendOp && isScriptScheme(value)
	}
	// Concatenation or other expression built on a
	// literal: dynamic, and a script-scheme head is
	// dangerous however it continues.
	return true
}

// isScriptScheme reports whether a literal target is a
// javascript:/data: URL, with the tab/newline stripping
// and leading-space trimming browsers apply to schemes.
func isScriptScheme(value string) bool {
	value = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	value = strings.TrimLeft(value, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	lower := strings.ToLower(value)
	return strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "data:")
}

func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	// Controls drop (pinned: " alice\nFAKE" aggregates
	// with "aliceFAKE"); padding trims.
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return foldExtraLetter(r)
	}, label)
	label = strings.TrimSpace(label)
	if label == "" {
		return ""
	}
	if reviewLabelShaped(label) {
		return "{redacted}~" + reviewHashSuffix(label)
	}
	return label
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return foldExtraLetter(r)
	}, method)
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if reviewSecretShaped(method) || len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped
// and control characters never reach the template.
func templateOf(raw string) string {
	u, err := parsePage(raw)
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else if folded, ok := reviewSegment(seg); ok {
			parts = append(parts, folded)
		} else {
			parts = append(parts, models.FoldPathSegment(folded))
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
