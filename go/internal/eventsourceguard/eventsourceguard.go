// Package eventsourceguard inventories EventSource
// (server-sent events) construction shapes in recorded
// HTML/JS bodies whose URL argument is a string literal,
// together with a literal withCredentials option in the
// same call.
//
// Why it matters: an EventSource is a long-lived
// credentialed channel when withCredentials is set — the
// browser keeps reconnecting with the user's cookies to
// whatever host the literal names. Cross-origin with
// credentials deserves a human look, and an https page
// opening an http event stream leaks the whole stream
// to the network for as long as it stays open.
//
// Verdicts:
//   - eventsourceguard_credentialed_cross_origin (loud):
//     withCredentials:true with a literal target on
//     another host (loopback page to loopback target is
//     the quiet dev shape).
//   - eventsourceguard_http_downgrade (loud): https page,
//     literal http target on a non-loopback host.
//   - eventsourceguard_cross_origin (quiet): literal
//     target on another host, no credentialed shape.
//   - eventsourceguard_same_origin (quiet): literal
//     same-origin target — the ordinary shape.
//
// Literal URL arguments only. Non-http(s) literal
// schemes are skipped. Target categories are recorded;
// target URLs and hosts never are. Signals, not
// findings: a credentialed stream from a first-party API
// subdomain is a normal architecture — a human confirms.
package eventsourceguard

import (
	"fmt"
	"net"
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
	VerdictCredentialedCrossOrigin = "eventsourceguard_credentialed_cross_origin"
	VerdictHTTPDowngrade           = "eventsourceguard_http_downgrade"
	VerdictCrossOrigin             = "eventsourceguard_cross_origin"
	VerdictSameOrigin              = "eventsourceguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated eventsourceguard signal. Shapes carries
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
// Fields are stripped of control characters at render
// time too, so no identity, method or template spelling
// can inject extra lines into a report.
func (e Entry) Detail() string {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	ids := make([]string, len(e.Identities))
	for i, id := range e.Identities {
		ids[i] = clean(id)
	}
	shapes := make([]string, len(e.Shapes))
	for i, shape := range e.Shapes {
		shapes[i] = clean(shape)
	}
	method, template := clean(e.Method), clean(e.Template)
	switch e.Verdict {
	case VerdictCredentialedCrossOrigin:
		return fmt.Sprintf("%s %s opens an EventSource to a literal cross-origin target with withCredentials:true (%s) — a long-lived channel reconnecting with the user's cookies to another host; signal only: a first-party API subdomain looks like this; fix if confirmed: scope credentials to origins that need them; %d hit(s), identities %s, statuses %v",
			method, template, strings.Join(shapes, ", "), e.Hits, strings.Join(ids, ", "), e.Statuses)
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page opening an EventSource to a literal http target (%s) — the stream downgrades to cleartext for as long as it stays open; fix if confirmed: use the https target; %d hit(s), identities %s, statuses %v",
			method, template, strings.Join(shapes, ", "), e.Hits, strings.Join(ids, ", "), e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s opens an EventSource to a literal cross-origin target (%s) — inventoried beside the same-origin shapes; %d hit(s), identities %s, statuses %v",
			method, template, strings.Join(shapes, ", "), e.Hits, strings.Join(ids, ", "), e.Statuses)
	default:
		return fmt.Sprintf("%s %s opens an EventSource to a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			method, template, strings.Join(shapes, ", "), e.Hits, strings.Join(ids, ", "), e.Statuses)
	}
}

// normalizeLabel trims an identity label and truncates it
// at the first control character, so padded spellings of
// one identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	if i := strings.IndexFunc(label, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}); i >= 0 {
		label = label[:i]
	}
	label = strings.TrimSpace(label)
	if len(label) > 128 {
		label = label[:128]
		for len(label) > 0 && !utf8.ValidString(label) {
			label = label[:len(label)-1]
		}
		label = strings.TrimSpace(label)
	}
	return label
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it, so
// padded spellings aggregate together.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		method = method[:32]
	}
	return method
}

// Analyze inventories EventSource in served HTML/JS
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
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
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

// Construction shapes over lexed code (bracket member
// access and optional chaining are normalised to dot form
// by lexJS, so window["Event"+"Source"] and
// window?.EventSource arrive as window.EventSource):
// a bare or global-qualified `new` (parentheses allowed),
// Reflect.construct, and a tracked alias of the global
// constructor. Matches glued to an identifier or a dot
// are lookalikes (foo.EventSource, EventSource2), not
// the global constructor.
var (
	eventSourceRe = regexp.MustCompile(
		`new(?:\s+(?:\(\s*)*|\s*(?:\(\s*)+)(?:(?:window|globalThis|self)\s*\.\s*)?EventSource(?:\s*\))*\s*\(`)
	reflectRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*(?:(?:window|globalThis|self)\s*\.\s*)?EventSource(?:\s*\))*\s*,`)
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*(?:(?:window|globalThis|self)\s*\.\s*)?EventSource(?:\s*\))*\s*(?:[;,\]\)\}|&?:]|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*\))*\s*(?:[;,\]\)\}|&?:]|$)`)
	destructureRe = regexp.MustCompile(
		`\{\s*(?:[^{}]*,\s*)?EventSource\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,[^{}]*)?\}\s*=\s*(?:\(\s*)*(?:window|globalThis|self)(?:\s*\))*\s*(?:[;,\]\)\}|&?:]|$)`)
	aliasUseRe = regexp.MustCompile(
		`new(?:\s+(?:\(\s*)*|\s*(?:\(\s*)+)([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*\))*\s*\(`)
	reflectAliasRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*\))*\s*,`)
)

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape / HTML entity
// spelling one, or a global qualifier for a bracket-
// concatenated name); bodies without any cannot match,
// so skip extraction and lexing entirely.
var scanNeedles = []string{
	"eventsource", "window", "globalthis", "self", `\u`, "&#",
	// Review 2026-12-29c: string-eval / Reflect.get /
	// named-frame spellings may assemble the constructor
	// name from concatenated pieces with no needle above.
	"reflect", "eval", "function", "settimeout", "frames",
}

func mayContain(body string) bool {
	lower := strings.ToLower(body)
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// scan inventories one body: executable snippets only,
// lexed so quoted, commented or prose code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(rewrite20261229c(snippet))
		scanCode(rewriteGlobalAliasChain29b(code), literals, page, add)
	}
}

func scanCode(code string, literals []jsLiteral, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	emit := func(literal string, options map[string]optValue) {
		target, targetLoopback := targetInfo(page, literal)
		if target == "script-scheme" || target == "data-scheme" ||
			target == "other-scheme" || target == "unparseable" {
			return
		}
		credentialed := false
		if v, ok := options["withCredentials"]; ok {
			credentialed = truthyOption(v, literals)
		}
		shape := "EventSource:" + target
		if credentialed {
			shape += ":withCredentials"
		}
		loud := false
		if target == "http-downgrade" {
			add(VerdictHTTPDowngrade, true, shape)
			loud = true
		}
		// Credentialed cross-origin is loud, except a
		// loopback page talking to a loopback target
		// (the dev shape). A public page opening a
		// credentialed stream to loopback stays loud:
		// that is local-service probing, not dev.
		if credentialed &&
			(target == "cross-origin" || target == "http-downgrade") &&
			!(targetLoopback && isLoopbackHost(page.Hostname())) {
			add(VerdictCredentialedCrossOrigin, true, shape)
			loud = true
		}
		if loud {
			return
		}
		if target == "cross-origin" {
			add(VerdictCrossOrigin, false, shape)
		} else {
			add(VerdictSameOrigin, false, shape)
		}
	}
	// emitCall handles new X(<literal>, <options>) with
	// argPos just past the opening parenthesis.
	emitCall := func(argPos int) {
		literal, ok := literalArg(code, argPos, literals)
		if !ok {
			// Review 2026-12-28: new EventSource(
			// new URL(url), options).
			literal, _, ok = unwrapConstructorArg(
				code, argPos, literals, "URL")
			if !ok {
				return
			}
		}
		emit(literal, parseOptions(callWindow(code, argPos-1), literals))
	}
	// emitReflect handles Reflect.construct(X,
	// [<literal>, <options>]) with openIdx at the
	// construct call's opening parenthesis.
	emitReflect := func(openIdx int) {
		args := splitTopLevel(callWindow(code, openIdx), ',')
		if len(args) < 2 {
			return
		}
		inner := strings.TrimSpace(args[1])
		if !strings.HasPrefix(inner, "[") {
			return
		}
		end := matchingBracket(inner, 0)
		if end < 0 || strings.TrimSpace(inner[end+1:]) != "" {
			return
		}
		parts := splitTopLevel(inner[1:end], ',')
		if len(parts) == 0 {
			return
		}
		literal, ok := literalArg(parts[0], 0, literals)
		if !ok {
			// Review 2026-12-29: Reflect.construct(
			// EventSource, [new URL(url), options])
			// hides the literal the same way the
			// direct constructor call did.
			literal, _, ok = unwrapConstructorArg(
				parts[0], 0, literals, "URL")
			if !ok {
				return
			}
		}
		var options map[string]optValue
		if len(parts) > 1 {
			options = parseObjectLiteral(strings.TrimSpace(parts[1]), literals)
		}
		emit(literal, options)
	}

	// Assignments and uses are processed in source
	// order, so a use before the alias assignment, or
	// after the alias is reassigned to something else,
	// does not count.
	type event struct {
		at     int
		kind   string // assign, destructure, call, reflect
		name   string
		rhs    string
		logic  bool
		trunc  bool
		argPos int
	}
	var events []event
	boundary := func(pos int) bool {
		return !identBefore(code, pos) && prevNonSpace(code, pos) != '.'
	}
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundary(m[0]) {
			continue // property assignment: foo.ES = ...
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue // ==, === or =>, not an assignment
		}
		// Cap the RHS window so many assignments in a
		// huge body cannot each scan the remainder.
		rhsEnd := m[1] + 256
		if rhsEnd > len(code) {
			rhsEnd = len(code)
		}
		events = append(events, event{at: m[0], kind: "assign",
			name: code[m[2]:m[3]], rhs: code[m[1]:rhsEnd], logic: m[4] >= 0,
			trunc: rhsEnd < len(code)})
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		events = append(events, event{at: m[0], kind: "destructure",
			name: code[m[2]:m[3]]})
	}
	for _, m := range eventSourceRe.FindAllStringIndex(code, -1) {
		if boundary(m[0]) {
			events = append(events, event{at: m[0], kind: "call", argPos: m[1]})
		}
	}
	for _, m := range reflectRe.FindAllStringIndex(code, -1) {
		if boundary(m[0]) {
			open := m[0] + strings.Index(code[m[0]:m[1]], "(")
			events = append(events, event{at: m[0], kind: "reflect", argPos: open})
		}
	}
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if name == "EventSource" || name == "window" ||
			name == "globalThis" || name == "self" || !boundary(m[0]) {
			continue
		}
		events = append(events, event{at: m[0], kind: "alias-call",
			name: name, argPos: m[1]})
	}
	for _, m := range reflectAliasRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if name == "EventSource" || name == "Reflect" || !boundary(m[0]) {
			continue
		}
		open := m[0] + strings.Index(code[m[0]:m[1]], "(")
		events = append(events, event{at: m[0], kind: "alias-reflect",
			name: name, argPos: open})
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].at < events[j].at
	})
	tracked := map[string]bool{}
	for _, e := range events {
		switch e.kind {
		case "assign":
			// A match ending at the RHS cap on a
			// non-terminator byte only matched the
			// end-of-string alternative at the cap:
			// the real terminator is unseen, so do
			// not track on it.
			rhsMatch := func(re *regexp.Regexp) []int {
				loc := re.FindStringSubmatchIndex(e.rhs)
				if loc == nil {
					return nil
				}
				if loc[1] == len(e.rhs) && e.trunc &&
					!strings.ContainsRune(";,\\)]}|&?:", rune(e.rhs[len(e.rhs)-1])) {
					return nil
				}
				return loc
			}
			if rhsMatch(aliasRHSRe) != nil {
				tracked[e.name] = true
			} else if loc := rhsMatch(aliasCopyRHSRe); loc != nil && tracked[e.rhs[loc[2]:loc[3]]] {
				tracked[e.name] = true
			} else if !e.logic {
				delete(tracked, e.name)
			}
		case "destructure":
			tracked[e.name] = true
		case "call":
			emitCall(e.argPos)
		case "reflect":
			emitReflect(e.argPos)
		case "alias-call":
			if tracked[e.name] {
				emitCall(e.argPos)
			}
		case "alias-reflect":
			if tracked[e.name] {
				emitReflect(e.argPos)
			}
		}
	}
}

func matchingBracket(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// truthyOption applies WebIDL boolean conversion to a
// literal option value; unknown expressions are not
// credentialed shapes.
func truthyOption(v optValue, literals []jsLiteral) bool {
	if v.isStr {
		return v.str != ""
	}
	raw := stripOuterParens(v.raw)
	negations := 0
	for strings.HasPrefix(raw, "!") {
		negations++
		raw = stripOuterParens(raw[1:])
	}
	var truthy bool
	switch {
	case raw == "true" || raw == "Infinity" || raw == "-Infinity" ||
		// Function/class/arrow values are truthy;
		// lookalike identifiers (asyncValue,
		// functionName) are unknown, not truthy.
		(strings.HasPrefix(raw, "function") && strings.Contains(raw, "(")) ||
		(strings.HasPrefix(raw, "class") && strings.HasSuffix(raw, "}")) ||
		(strings.HasPrefix(raw, "async") &&
			(strings.Contains(raw, "=>") || strings.Contains(raw, "("))):
		truthy = true
	case raw == "false" || raw == "null" || raw == "undefined" ||
		raw == "NaN" || raw == "" ||
		(strings.HasPrefix(raw, "void") && len(raw) > 4 &&
			(raw[4] == '(' || raw[4] == '\x01' ||
				raw[4] >= '0' && raw[4] <= '9')):
		truthy = false
	case strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}"):
		truthy = true // any object
	case strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"):
		truthy = true // any array, even [0]
	case strings.HasPrefix(raw, "\x01"):
		// A negated or parenthesised string literal.
		if value, next, ok := literalPrimary(raw, 0, literals); ok && next == len(raw) {
			truthy = value != ""
		} else {
			return false
		}
	default:
		if n, ok := parseJSNumber(raw); ok {
			truthy = n != 0
		} else {
			return false
		}
	}
	if negations%2 == 1 {
		return !truthy
	}
	return truthy
}

// parseJSNumber reads a JS numeric literal spelling:
// decimal, hex/octal/binary, and BigInt (1n) forms.
func parseJSNumber(raw string) (float64, bool) {
	s := strings.TrimSuffix(raw, "n")
	s = strings.ReplaceAll(s, "_", "")
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return n, true
	}
	neg := false
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		neg = s[0] == '-'
		s = s[1:]
	}
	var base int
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		base, s = 16, s[2:]
	case strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0B"):
		base, s = 2, s[2:]
	case strings.HasPrefix(s, "0o") || strings.HasPrefix(s, "0O"):
		base, s = 8, s[2:]
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		return -float64(n), true
	}
	return float64(n), true
}

// stripOuterParens removes parentheses that wrap the
// whole expression, repeatedly.
func stripOuterParens(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		wraps := true
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i != len(s)-1 {
					wraps = false
				}
			}
		}
		if !wraps || depth != 0 {
			return s
		}
		s = s[1 : len(s)-1]
	}
	return s
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away. Browser URL cleanup
// applies: leading C0/space trimmed, tab/LF/CR removed,
// backslashes read as slashes for special schemes, a
// percent-spelled host decoded, and special-scheme
// slash spellings read as a browser reads them. An
// https page opening an http loopback stream is not a
// downgrade: loopback is potentially trustworthy.
func targetKind(page *url.URL, literal string) string {
	kind, _ := targetInfo(page, literal)
	return kind
}

func targetInfo(page *url.URL, literal string) (string, bool) {
	cleaned := strings.TrimFunc(literal, func(r rune) bool { return r <= ' ' })
	cleaned = perfReplacer1.
		Replace(cleaned)
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return "script-scheme", false
		}
	}
	if strings.HasPrefix(lower, "data:") {
		return "data-scheme", false
	}
	cleaned = normalizeSpecialScheme(page, cleaned)
	cleaned = decodePercentHost(cleaned)
	ref, err := url.Parse(cleaned)
	if err != nil {
		return "unparseable", false
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme", false
	}
	resolved := page.ResolveReference(ref)
	loopback := isLoopbackHost(resolved.Hostname())
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") && !loopback {
		return "http-downgrade", loopback
	}
	if originHost(page) != originHost(resolved) {
		return "cross-origin", loopback
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		// Scheme-only difference on one host: the
		// downgrade shape above, or loopback http
		// from an https loopback page — same host,
		// potentially trustworthy either way.
		if loopback {
			return "same-origin", loopback
		}
		return "cross-origin", loopback
	}
	return "same-origin", loopback
}

// normalizeSpecialScheme reads http/https slash
// spellings as WHATWG URL parsing does against the page
// base: "https:///host" and a different-scheme
// "http:host" spell an authority, a same-scheme
// "https:host/path" without "//" is a relative path on
// the page host, and "///host" is protocol-relative.
func normalizeSpecialScheme(page *url.URL, cleaned string) string {
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"https", "http"} {
		if !strings.HasPrefix(lower, scheme+":") {
			continue
		}
		rest := cleaned[len(scheme)+1:]
		slashes := 0
		for slashes < len(rest) && rest[slashes] == '/' {
			slashes++
		}
		if slashes >= 2 {
			return scheme + "://" + rest[slashes:]
		}
		if strings.EqualFold(page.Scheme, scheme) {
			return rest // relative reference on the page host
		}
		return scheme + "://" + rest[slashes:]
	}
	if strings.HasPrefix(cleaned, "//") {
		return "//" + strings.TrimLeft(cleaned, "/")
	}
	return cleaned
}

// decodePercentHost percent-decodes the authority host
// of an absolute or protocol-relative URL, as browsers
// do before resolving it; Go's parser rejects escapes
// there. The decoded host must be plain host characters,
// otherwise the input is returned unchanged.
func decodePercentHost(raw string) string {
	authorityAt := -1
	if i := strings.Index(raw, "://"); i >= 0 {
		authorityAt = i + 3
	} else if strings.HasPrefix(raw, "//") {
		authorityAt = 2
	}
	if authorityAt < 0 {
		return raw
	}
	rest := raw[authorityAt:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	if !strings.Contains(hostport, "%") {
		return raw
	}
	decoded, err := url.PathUnescape(hostport)
	if err != nil || decoded == hostport {
		return raw
	}
	// Decoding must not manufacture authority structure
	// (a %3A colon or %5B bracket is a forbidden host
	// code point to a browser, not a port or IPv6 host).
	if strings.Count(decoded, ":") != strings.Count(hostport, ":") ||
		strings.Count(decoded, "[") != strings.Count(hostport, "[") ||
		strings.Count(decoded, "]") != strings.Count(hostport, "]") {
		return raw
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return raw
		}
	}
	return raw[:authorityAt] + userinfo + decoded + suffix
}

// parsePage parses a recorded page URL, decoding a
// percent-spelled host the way a browser would.
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	decoded := decodePercentHost(raw)
	if decoded == raw {
		return page, err
	}
	return url.Parse(decoded)
}

// isLoopbackHost reports whether the host is one
// browsers treat as potentially trustworthy: localhost
// and *.localhost (trailing dot included), any loopback
// IP (the whole 127/8 range, ::1 in any spelling), and
// inet_aton spellings of 127/8 (127.1, 0x7f000001,
// 2130706433). A public name that merely resolves to
// loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if canonical, ok := canonicalIPv4(host); ok {
		return strings.HasPrefix(canonical, "127.")
	}
	return false
}

// originHost is the canonical host: lower-cased, a
// trailing dot folded away, IP spellings folded (127.1,
// 0x7f000001 and 2130706433 are 127.0.0.1 to a browser),
// default port stripped even with leading zeros (:0443),
// other ports normalised.
func originHost(u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone is not part of the origin
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if canonical, ok := canonicalIPv4(host); ok {
		host = canonical
	}
	port := u.Port()
	if port == "" {
		return host
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return host + ":" + port
	}
	if (strings.EqualFold(u.Scheme, "https") && n == 443) ||
		(strings.EqualFold(u.Scheme, "http") && n == 80) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

// canonicalIPv4 parses WHATWG IPv4 spellings (1-4 parts,
// decimal/octal/hex) to dotted decimal.
func canonicalIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		var n uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			n, err = strconv.ParseUint(part[2:], 16, 64)
			if part[2:] == "" {
				n, err = 0, nil
			}
		case len(part) > 1 && part[0] == '0':
			n, err = strconv.ParseUint(part, 8, 64)
		default:
			n, err = strconv.ParseUint(part, 10, 64)
		}
		if err != nil {
			return "", false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		(addr>>24)&0xff, (addr>>16)&0xff, (addr>>8)&0xff, addr&0xff), true
}

// parseLiteral reads a JS string literal at or after i
// (skipping spaces), decoding escapes as JavaScript
// does. Only plain literals count: a template literal
// containing ${ is dynamic and rejected, as is any
// non-literal expression or unterminated literal.
// Returns the value and the index just past the closing
// quote.
func parseLiteral(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	value, dynamic, _, next := scanLiteral(s, i)
	if dynamic {
		return "", i, false
	}
	return value, next, true
}

// jsLiteral is one decoded string/template literal; the
// lexed code carries it as a \x01<index>\x02 placeholder.
type jsLiteral struct {
	value   string
	dynamic bool // template interpolation or unterminated
}

// lexJS blanks //, /* */, Annex-B HTML-like (<!-- and
// line-leading -->) and hashbang comments, replaces
// string/template literals with placeholders (decoded
// values in the returned table; template interpolations
// are lexed and appended so calls inside ${...} still
// inventory), skips regex literals, decodes
// unicode-escaped identifier characters, folds unicode
// whitespace to a plain space, and normalises bracket
// member access and optional chaining to dot form
// (window["Event"+"Source"] and window?.EventSource
// both arrive as window.EventSource). Code quoted in a
// comment, string or regex is therefore inert.
func lexJS(src string) (string, []jsLiteral) {
	var out strings.Builder
	var literals []jsLiteral
	if strings.HasPrefix(src, "#!") {
		// Hashbang line: not code.
		if nl := strings.IndexByte(src, '\n'); nl >= 0 {
			src = src[nl:]
		} else {
			src = ""
		}
	}
	lexJSInto(src, &out, &literals, 0)
	return normalizeMemberAccess(out.String(), literals), literals
}

var (
	bracketMemberRe = regexp.MustCompile(
		"([A-Za-z0-9_$\\])])\\s*\\[\\s*\x01([0-9]+)\x02\\s*\\]")
	bracketConcatRe = regexp.MustCompile(
		"([A-Za-z0-9_$\\])])\\s*\\[\\s*(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)+)\\s*\\]")
	placeholderScanRe = regexp.MustCompile("\x01([0-9]+)\x02")
	optionalBracketRe = regexp.MustCompile(`\?\.\s*\[`)
	optionalChainRe   = regexp.MustCompile(`\?\.\s*([A-Za-z_$])`)
	identNameRe       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

// normalizeMemberAccess folds bracket/optional member
// spellings to dot form. Only a bracket glued to a value
// (identifier, ) or ]) is member access: an array
// literal like ["withCredentials"] in an options object
// is left for the options parser.
func normalizeMemberAccess(code string, literals []jsLiteral) string {
	// window?.['Name'] is window['Name']: drop the ?.
	// before the bracket so bracket normalisation
	// yields one dot, not two.
	code = optionalBracketRe.ReplaceAllString(code, "[")
	code = optionalChainRe.ReplaceAllString(code, ".$1")
	code = bracketConcatRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketConcatRe.FindStringSubmatch(m)
		var value strings.Builder
		for _, ph := range placeholderScanRe.FindAllStringSubmatch(sub[2], -1) {
			n, err := strconv.Atoi(ph[1])
			if err != nil || n < 0 || n >= len(literals) || literals[n].dynamic {
				return m
			}
			value.WriteString(literals[n].value)
		}
		if !identNameRe.MatchString(value.String()) {
			return m
		}
		return sub[1] + "." + value.String()
	})
	code = bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := bracketMemberRe.FindStringSubmatch(m)
		n, err := strconv.Atoi(sub[2])
		if err != nil || n < 0 || n >= len(literals) ||
			literals[n].dynamic || !identNameRe.MatchString(literals[n].value) {
			return m
		}
		return sub[1] + "." + literals[n].value
	})
	return code
}

// maxLexDepth bounds template-interpolation nesting
// lexed recursively, so a body of nested ${`...`}
// cannot make lexing quadratic or exhaust the stack.
const maxLexDepth = 32

func lexJSInto(src string, out *strings.Builder, literals *[]jsLiteral, depth int) {
	prevSignificant := byte(0)
	lastWord := ""
	lineBlank := true // only whitespace since the last newline
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case strings.HasPrefix(src[i:], "<!--"):
			// Annex B HTML-like comment: to end of
			// line. The legacy <script><!-- ... //-->
			// wrapper therefore leaves the code live.
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case lineBlank && strings.HasPrefix(src[i:], "-->"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
			lineBlank = false
		case c == '\'' || c == '"' || c == '`':
			value, dynamic, interpolations, next := scanLiteral(src, i)
			out.WriteString("\x01" + strconv.Itoa(len(*literals)) + "\x02")
			*literals = append(*literals, jsLiteral{value, dynamic})
			i = next
			prevSignificant = '"'
			lastWord = ""
			lineBlank = false
			if depth < maxLexDepth {
				for _, inner := range interpolations {
					out.WriteByte(';')
					lexJSInto(inner, out, literals, depth+1)
					out.WriteByte(';')
				}
			}
		case c == '/' && regexAllowed(prevSignificant, lastWord):
			i = scanRegex(src, i)
			out.WriteByte('0')
			prevSignificant = '0'
			lastWord = ""
			lineBlank = false
		case c == '\\' && i+1 < len(src) && src[i+1] == 'u':
			// Unicode-escaped identifier character.
			if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
				out.WriteString(decoded)
				if r, _ := utf8.DecodeRuneInString(decoded); unicode.IsLetter(r) || r == '$' || r == '_' {
					prevSignificant = 'a'
					lastWord = appendWord(lastWord, decoded)
				} else {
					prevSignificant = ' '
					lastWord = ""
				}
				i = next
			} else {
				out.WriteByte(' ')
				i += 2
			}
			lineBlank = false
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if unicode.IsSpace(r) || r == '\ufeff' {
				out.WriteByte(' ')
			} else {
				out.WriteString(src[i : i+size])
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					prevSignificant = 'a'
					lastWord = appendWord(lastWord, string(r))
				} else {
					prevSignificant = ' '
					lastWord = ""
				}
				lineBlank = false
			}
			i += size
		default:
			out.WriteByte(c)
			switch {
			case c == '\n' || c == '\r':
				lineBlank = true
			case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			default:
				lineBlank = false
			}
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			case isIdentByte(c):
				prevSignificant = 'a'
				lastWord = appendWord(lastWord, string(c))
			default:
				prevSignificant = c
				lastWord = ""
			}
			i++
		}
	}
}

// appendWord tracks the current identifier for regex
// disambiguation, capped so a huge identifier run in a
// recorded body cannot make lexing quadratic.
func appendWord(word, add string) string {
	if len(word) > 16 {
		return word
	}
	return word + add
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '$' || c == '_'
}

func regexAllowed(prev byte, lastWord string) bool {
	switch lastWord {
	case "return", "typeof", "case", "delete", "void", "in",
		"of", "instanceof", "new", "throw", "yield", "await",
		"else", "do":
		return true
	}
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{',
		';', '+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

// scanRegex returns the index just past a regex literal
// starting at src[i] ('/'), honouring escapes and classes.
func scanRegex(src string, i int) int {
	inClass := false
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				j++
				for j < len(src) && isIdentByte(src[j]) {
					j++ // flags
				}
				return j
			}
		case '\n':
			return j
		}
	}
	return len(src)
}

// scanLiteral decodes the string/template literal at
// src[i]. Template interpolations are returned as raw
// code snippets; dynamic reports interpolation or an
// unterminated literal.
func scanLiteral(src string, i int) (string, bool, []string, int) {
	quote := src[i]
	var value strings.Builder
	var interpolations []string
	dynamic := false
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), dynamic, interpolations, j + 1
		}
		if c == '\n' && quote != '`' {
			return value.String(), true, interpolations, j
		}
		if quote == '`' && c == '$' && j+1 < len(src) && src[j+1] == '{' {
			dynamic = true
			inner, next := scanInterpolation(src, j+2)
			interpolations = append(interpolations, inner)
			j = next
			continue
		}
		if c == '\\' && j+1 < len(src) {
			decoded, next := decodeEscape(src, j)
			value.WriteString(decoded)
			j = next
			continue
		}
		value.WriteByte(c)
		j++
	}
	return value.String(), true, interpolations, j
}

// scanInterpolation returns the code inside a ${...}
// starting just after the brace, and the index past the
// matching close brace. It is a single iterative pass
// with an explicit context stack (brace, quote, template)
// so deeply nested templates cannot make it recursive
// or quadratic.
func scanInterpolation(src string, i int) (string, int) {
	stack := []byte{'{'}
	for j := i; j < len(src); j++ {
		top := stack[len(stack)-1]
		c := src[j]
		switch top {
		case '\'', '"':
			switch c {
			case '\\':
				j++
			case top, '\n':
				stack = stack[:len(stack)-1]
			}
		case '`':
			switch {
			case c == '\\':
				j++
			case c == '`':
				stack = stack[:len(stack)-1]
			case c == '$' && j+1 < len(src) && src[j+1] == '{':
				stack = append(stack, '{')
				j++
			}
		default: // '{' code context
			switch c {
			case '\'', '"', '`', '{':
				stack = append(stack, c)
			case '}':
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return src[i:j], j + 1
				}
			}
		}
	}
	return src[i:], len(src)
}

// decodeEscape decodes the escape at src[i] (a backslash)
// as JavaScript does: \xHH, \uHHHH, \u{...} (with
// surrogate pairs), legacy octal, line continuations.
func decodeEscape(src string, i int) (string, int) {
	if i+1 >= len(src) {
		return "", len(src)
	}
	c := src[i+1]
	switch c {
	case 'n':
		return "\n", i + 2
	case 't':
		return "\t", i + 2
	case 'r':
		return "\r", i + 2
	case 'b':
		return "\b", i + 2
	case 'f':
		return "\f", i + 2
	case 'v':
		return "\v", i + 2
	case '\n':
		return "", i + 2
	case '\r':
		if i+2 < len(src) && src[i+2] == '\n' {
			return "", i + 3
		}
		return "", i + 2
	case 'x':
		if i+3 < len(src) {
			if n, err := strconv.ParseInt(src[i+2:i+4], 16, 32); err == nil {
				return string(rune(n)), i + 4
			}
		}
	case 'u':
		if decoded, next, ok := decodeUnicodeEscape(src, i); ok {
			return decoded, next
		}
	case '0', '1', '2', '3', '4', '5', '6', '7':
		end := i + 1
		for end < len(src) && end < i+4 && src[end] >= '0' && src[end] <= '7' {
			end++
		}
		if n, err := strconv.ParseInt(src[i+1:end], 8, 32); err == nil {
			return string(rune(n)), end
		}
	}
	return string(c), i + 2
}

func decodeUnicodeEscape(src string, i int) (string, int, bool) {
	// src[i] is the backslash, src[i+1] is 'u'.
	if i+2 < len(src) && src[i+2] == '{' {
		end := strings.IndexByte(src[i:], '}')
		if end > 0 {
			if n, err := strconv.ParseInt(src[i+3:i+end], 16, 32); err == nil &&
				n >= 0 && n <= 0x10FFFF {
				return string(rune(n)), i + end + 1, true
			}
		}
		return "", i, false
	}
	if i+5 < len(src) {
		n, err := strconv.ParseInt(src[i+2:i+6], 16, 32)
		if err != nil {
			return "", i, false
		}
		next := i + 6
		if n >= 0xD800 && n <= 0xDBFF && next+5 < len(src) &&
			src[next] == '\\' && src[next+1] == 'u' {
			if lo, err := strconv.ParseInt(src[next+2:next+6], 16, 32); err == nil &&
				lo >= 0xDC00 && lo <= 0xDFFF {
				return string(rune(0x10000 + (n-0xD800)*0x400 + (lo - 0xDC00))), next + 6, true
			}
		}
		return string(rune(n)), next, true
	}
	return "", i, false
}

// literalArg reads a statically-known string argument at
// pos in lexed code: a placeholder, a parenthesised
// literal, or a concatenation of literals. Anything glued
// to a dynamic part is rejected.
func literalArg(code string, pos int, literals []jsLiteral) (string, bool) {
	value, next, ok := literalExpr(code, pos, literals)
	if !ok {
		return "", false
	}
	next = skipSpace(code, next)
	if next < len(code) && code[next] != ',' && code[next] != ')' {
		return "", false
	}
	return value, true
}

func literalExpr(code string, pos int, literals []jsLiteral) (string, int, bool) {
	return literalExprDepth(code, pos, literals, 0)
}

func literalExprDepth(code string, pos int, literals []jsLiteral, depth int) (string, int, bool) {
	value, next, ok := literalPrimaryDepth(code, pos, literals, depth)
	if !ok {
		return "", pos, false
	}
	for {
		plus := skipSpace(code, next)
		if plus >= len(code) || code[plus] != '+' {
			return value, next, true
		}
		right, after, ok := literalPrimaryDepth(code, plus+1, literals, depth)
		if !ok {
			return "", pos, false
		}
		value += right
		next = after
	}
}

func literalPrimary(code string, pos int, literals []jsLiteral) (string, int, bool) {
	return literalPrimaryDepth(code, pos, literals, 0)
}

// literalPrimaryDepth caps parenthesis nesting so a
// body of (((...))) cannot exhaust the stack.
func literalPrimaryDepth(code string, pos int, literals []jsLiteral, depth int) (string, int, bool) {
	if depth > 64 {
		return "", pos, false
	}
	pos = skipSpace(code, pos)
	if pos >= len(code) {
		return "", pos, false
	}
	if code[pos] == '(' {
		value, next, ok := literalExprDepth(code, pos+1, literals, depth+1)
		if !ok {
			return "", pos, false
		}
		next = skipSpace(code, next)
		if next >= len(code) || code[next] != ')' {
			return "", pos, false
		}
		return value, next + 1, true
	}
	if code[pos] != '\x01' {
		return "", pos, false
	}
	end := strings.IndexByte(code[pos:], '\x02')
	if end < 0 {
		return "", pos, false
	}
	idx, err := strconv.Atoi(code[pos+1 : pos+end])
	if err != nil || idx < 0 || idx >= len(literals) || literals[idx].dynamic {
		return "", pos, false
	}
	return literals[idx].value, pos + end + 1, true
}

func skipSpace(code string, pos int) int {
	for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t' ||
		code[pos] == '\n' || code[pos] == '\r' || code[pos] == '\f' ||
		code[pos] == '\v') {
		pos++
	}
	return pos
}

// placeholderValue resolves a bracket-notation capture.
func placeholderValue(code string, start, end int, literals []jsLiteral) (string, bool) {
	if start < 0 {
		return "", false
	}
	idx, err := strconv.Atoi(code[start:end])
	if err != nil || idx < 0 || idx >= len(literals) || literals[idx].dynamic {
		return "", false
	}
	return literals[idx].value, true
}

// identBefore reports whether the match at pos is glued
// to a preceding identifier character or '$'.
func identBefore(code string, pos int) bool {
	if pos == 0 {
		return false
	}
	c := code[pos-1]
	if c >= 0x80 {
		r, _ := utf8.DecodeLastRuneInString(code[:pos])
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return isIdentByte(c)
}

func prevNonSpace(code string, pos int) byte {
	for pos > 0 {
		pos--
		if code[pos] != ' ' && code[pos] != '\t' && code[pos] != '\n' &&
			code[pos] != '\r' {
			return code[pos]
		}
	}
	return 0
}

// optValue is one evaluated option value: a static string
// or the raw token text of a non-string literal.
type optValue struct {
	str   string
	isStr bool
	raw   string
}

// parseOptions evaluates the second argument's object
// literal as JavaScript would: last duplicate wins,
// nested objects do not leak, a spread of a literal
// object merges in order, and an unknown spread or
// computed key clears what came before it.
func parseOptions(window string, literals []jsLiteral) map[string]optValue {
	args := splitTopLevel(window, ',')
	if len(args) < 2 {
		return nil
	}
	return parseObjectLiteral(strings.TrimSpace(args[1]), literals)
}

func parseObjectLiteral(s string, literals []jsLiteral) map[string]optValue {
	return parseObjectLiteralDepth(s, literals, 0)
}

var objectCallRe = regexp.MustCompile(
	`^(?:(?:window|globalThis|self)\s*\.\s*)?Object\s*\.\s*(assign|freeze|seal)\s*\(`)

var getterRe = regexp.MustCompile(
	`(?s)^(async\s+)?(get\s+)?([A-Za-z_$][A-Za-z0-9_$]*|\x01[0-9]+\x02|\[\s*\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*\s*\])\s*\(\s*\)\s*\{(.*)\}$`)

var returnRe = regexp.MustCompile(`(?s)\breturn\b\s*([^;}]*)`)

// parseObjectLiteralDepth additionally unwraps
// parenthesised options and Object.assign/freeze/seal
// of literal objects, and reads getter/method entries
// as JavaScript would. Depth is capped so nested
// spreads cannot make it quadratic or exhaust the stack.
func parseObjectLiteralDepth(s string, literals []jsLiteral, depth int) map[string]optValue {
	out := map[string]optValue{}
	if depth > 32 {
		return out
	}
	s = stripOuterParens(strings.TrimSpace(s))
	if m := objectCallRe.FindStringSubmatchIndex(s); m != nil {
		open := m[1] - 1
		end := matchingParen(s, open)
		if end < 0 || strings.TrimSpace(s[end+1:]) != "" {
			return out
		}
		args := splitTopLevel(s[open+1:end], ',')
		if s[m[2]:m[3]] != "assign" {
			if len(args) == 1 {
				return parseObjectLiteralDepth(args[0], literals, depth+1)
			}
			return out
		}
		for _, arg := range args {
			arg = stripOuterParens(strings.TrimSpace(arg))
			if strings.HasPrefix(arg, "{") || objectCallRe.MatchString(arg) {
				for k, v := range parseObjectLiteralDepth(arg, literals, depth+1) {
					out[k] = v
				}
			} else {
				out = map[string]optValue{} // unknown source may overwrite
			}
		}
		return out
	}
	if !strings.HasPrefix(s, "{") {
		return out
	}
	end := matchingBrace(s, 0)
	if end < 0 || strings.TrimSpace(s[end+1:]) != "" {
		return out
	}
	for _, entry := range splitTopLevel(s[1:end], ',') {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "...") {
			rest := stripOuterParens(strings.TrimSpace(entry[3:]))
			if strings.HasPrefix(rest, "{") || objectCallRe.MatchString(rest) {
				for k, v := range parseObjectLiteralDepth(rest, literals, depth+1) {
					out[k] = v
				}
			} else {
				out = map[string]optValue{}
			}
			continue
		}
		if m := getterRe.FindStringSubmatch(entry); m != nil {
			name, ok := optionKey(strings.TrimSpace(m[3]), literals)
			if !ok {
				out = map[string]optValue{}
				continue
			}
			if m[2] != "" { // get name() { return <value> }
				if r := returnRe.FindStringSubmatch(m[4]); r != nil {
					out[name] = optionValue(strings.TrimSpace(r[1]), literals)
				} else {
					out[name] = optValue{raw: "undefined"}
				}
			} else {
				out[name] = optValue{raw: "function(){}"} // method value
			}
			continue
		}
		colon := topLevelIndex(entry, ':')
		if colon < 0 {
			// Shorthand {withCredentials}: value unknown.
			if isIdent(entry) {
				out[entry] = optValue{raw: "\x00unknown"}
			} else {
				out = map[string]optValue{}
			}
			continue
		}
		key := strings.TrimSpace(entry[:colon])
		value := strings.TrimSpace(entry[colon+1:])
		name, ok := optionKey(key, literals)
		if !ok {
			out = map[string]optValue{}
			continue
		}
		out[name] = optionValue(value, literals)
	}
	return out
}

func matchingParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func optionKey(key string, literals []jsLiteral) (string, bool) {
	if isIdent(key) {
		return key, true
	}
	// Computed key: ["withCredentials"] or
	// ["with" + "Credentials"].
	if strings.HasPrefix(key, "[") && strings.HasSuffix(key, "]") {
		inner := strings.TrimSpace(key[1 : len(key)-1])
		if v, next, ok := literalExpr(inner, 0, literals); ok &&
			skipSpace(inner, next) == len(inner) {
			return v, true
		}
		return "", false
	}
	if strings.HasPrefix(key, "\x01") {
		if v, next, ok := literalPrimary(key, 0, literals); ok &&
			skipSpace(key, next) == len(key) {
			return v, true
		}
	}
	return "", false
}

func optionValue(value string, literals []jsLiteral) optValue {
	if v, next, ok := literalExpr(value, 0, literals); ok &&
		skipSpace(value, next) == len(value) {
		return optValue{str: v, isStr: true}
	}
	return optValue{raw: strings.Join(strings.Fields(value), "")}
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) || (i == 0 && s[i] >= '0' && s[i] <= '9') {
			return false
		}
	}
	return true
}

// splitTopLevel splits on sep at nesting depth zero,
// respecting (), {} and [] (strings are placeholders).
func splitTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		default:
			if s[i] == sep && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

func topLevelIndex(s string, target byte) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		default:
			if s[i] == target && depth == 0 {
				return i
			}
		}
	}
	return -1
}

func matchingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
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
// Segments are split on the escaped path (so %2F cannot
// smuggle a token past the fold as extra segments) and
// a segment carrying control characters folds to {id},
// so it can neither leak nor inject detail lines.
func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) || strings.IndexFunc(seg, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}) >= 0 {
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
