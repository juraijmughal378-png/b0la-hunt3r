// Package serviceworker inventories
// navigator.serviceWorker.register shapes in recorded
// HTML/JS: which script a page tries to install as its
// service worker, and with what scope.
//
// Why it matters: a service worker is a persistent,
// origin-wide network proxy that survives the tab. An http
// script URL means the worker code itself travels a
// network-writable channel (browsers refuse it outside
// loopback, so its presence signals a broken or downgraded
// deployment); a cross-origin script is likewise refused
// and signals the same. A root scope '/' hands the worker
// every path on the origin — inventoried quietly, because
// scope is where a small compromise becomes total.
//
// Verdicts:
//   - serviceworker_http_script (loud): register() with an
//     http script URL on a non-loopback host.
//   - serviceworker_cross_origin_script (loud): register()
//     script resolving to a different host than the page.
//   - serviceworker_broad_scope (quiet): explicit scope
//     resolving to the origin root '/'. Also emitted beside
//     a loud verdict for the same call.
//   - serviceworker_same_origin_script (quiet): same-host
//     https (or loopback http) script — the ordinary shape.
//
// Register/scope category shapes are recorded; script URLs,
// hosts and scope paths never are. Only literal string
// arguments are inventoried — a variable argument's value
// is unknowable offline and is skipped, never guessed.
// Signals, not findings: registration may be guarded by
// runtime checks the recording does not show.
package serviceworker

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPScript        = "serviceworker_http_script"
	VerdictCrossOriginScript = "serviceworker_cross_origin_script"
	VerdictBroadScope        = "serviceworker_broad_scope"
	VerdictSameOriginScript  = "serviceworker_same_origin_script"
)

// maxBodyScan bounds the HTML/JS scanned per response.
const maxBodyScan = 256 * 1024

// Registration is navigator.serviceWorker.register,
// case-sensitive: the navigator object may be bare or on a
// global object, in dot, bracket or optional-chain
// notation. Matches preceded by a member dot or $
// (foo.serviceWorker, myserviceWorker) are other objects
// and are filtered in scan.
const globalObject = `(?:window|self|globalThis|top|parent|frames|opener)`

// globalChain is a chain of global-object spellings
// (review 2026-12-28b): repeated and frame qualifiers
// (frames/opener, indexed frames) reach the same
// navigator on a same-origin frame. Each link may be
// spelled with an optional chain or a bracket literal
// (2026-12-29: window?.top, frames?.[0], window['top']
// were missed while window?.navigator already worked).
const globalIndex = `(?:\s*(?:\?\.)?\s*\[\s*[0-9]+\s*\])*`
const globalChain = globalObject + globalIndex +
	`(?:(?:\s*(?:\?\.|\.)\s*` + globalObject +
	`|\s*(?:\?\.)?\s*\[\s*["']` + globalObject + `["']\s*\])` +
	globalIndex + `)*`

func memberOf(name string) string {
	return `(?:\s*(?:\?\.|\.)\s*` + name +
		`|\s*(?:\?\.)?\s*\[\s*["']` + name + `["']\s*\])`
}

var registerRe = regexp.MustCompile(
	`(?:\b` + globalChain + memberOf("navigator") + `|\bnavigator)` +
		memberOf("serviceWorker") + memberOf("register") +
		`\s*(?:\?\.)?\s*\(`)

// Entry is one aggregated serviceworker signal. Shapes
// carries "register:same-origin:scope-root" style shapes
// only — never script URLs or hosts.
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
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewDedupeShapes(e.Shapes), ", ")
	e.Statuses = reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictHTTPScript:
		return fmt.Sprintf("%s %s registers a service worker (%s) from an http script URL — worker code over a network-writable channel, refused by browsers outside loopback; %d hit(s), identities %s, statuses %v — signal only: confirm the registration is intended; fix if confirmed: serve and register the worker over https same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginScript:
		return fmt.Sprintf("%s %s registers a service worker (%s) from a cross-origin script URL — browsers refuse cross-origin workers, so this signals a broken or hijacked registration path; %d hit(s), identities %s, statuses %v — signal only: confirm the script origin is intended; fix if confirmed: host the worker same-origin over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictBroadScope:
		return fmt.Sprintf("%s %s registers a service worker (%s) with root scope '/' — the worker proxies every path on the origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginScript:
		return fmt.Sprintf("%s %s registers a same-origin service worker (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s inventoried (%s) — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories service-worker registration shapes in
// served HTML/JS responses, loud first, then method,
// template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, origin, template, verdict string, loud bool, shape string) {
		method := reviewMethod(ex.Method)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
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
		if label := reviewLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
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
		page, err := review28bParsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		origin := reviewOrigin(page)
		scan(body, page, func(verdict string, loud bool, shape string) {
			add(ex, origin, template, verdict, loud, shape)
		})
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if a, b := strings.Join(out[i].Identities, "\x00"),
			strings.Join(out[j].Identities, "\x00"); a != b {
			return a < b
		}
		return out[i].Hits < out[j].Hits
	})
	return out
}

// scan inventories one body. add records one hit.
func scan(rawBody string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	body := rewriteGlobalAliasChain29b(normalizeBracketConcat(codeView(rewrite20261229c(rawBody))))
	// Trigger prefilter (2026-12-21 speed): every emit
	// path ends in a .register( call, including alias
	// forms rewriteAliases canonicalises, so absence of
	// "register" in the code view proves no emit.
	if !strings.Contains(body, "register") {
		return
	}
	shadowed := navigatorShadowed(body)
	qualShadowed := review28bShadowedQualifiers(body)
	// Alias uses (const sw = navigator.serviceWorker;
	// sw.register(...)) are rewritten to the canonical
	// receiver so one path judges every spelling.
	body = rewriteAliases(body)
	// Bound total literal/options scanning so many
	// register-shaped prefixes inside one long string
	// cannot make the scan quadratic in the body size.
	scanWork := 0
	// Review 2026-12-29c: register-shaped text quoted
	// inside a string literal is not a call; string-eval
	// contents were already spliced back as live code by
	// rewrite20261229c, so they are outside any literal.
	literalSpans := c29LiteralSpans(body)
	for _, m := range registerRe.FindAllStringIndex(body, -1) {
		if scanWork > 2<<20 {
			break
		}
		if c29InSpans(literalSpans, m[0]) {
			continue
		}
		if precededByMember(body, m[0]) {
			continue
		}
		if shadowed && strings.HasPrefix(body[m[0]:], "navigator") {
			continue // locally declared navigator is not the platform API
		}
		if review28bMatchShadowed(body[m[0]:m[1]], qualShadowed) {
			continue // locally bound qualifier is not the global/frame
		}
		script, end, ok := parseLiteralConcat(body, m[1])
		if end > m[1] {
			scanWork += end - m[1]
		}
		if !ok || strings.TrimSpace(script) == "" {
			continue // variable/dynamic argument: never guessed
		}
		options, ok := optionsObject(body, end)
		scanWork += len(options)
		if !ok {
			continue // literal glued to a dynamic expression
		}
		resolved, cross, _, ok := classify(page, script)
		if !ok {
			continue // non-http(s) script: not inventoried
		}
		scopeKind, broad := scopeShape(page, options)
		plainHTTP := strings.EqualFold(resolved.Scheme, "http") &&
			!isLoopback(resolved.Hostname())
		kind := "same-origin"
		if cross {
			kind = "cross-origin"
		}
		if plainHTTP {
			kind = "http"
		}
		shape := "register:" + kind + ":" + scopeKind
		loud := false
		if plainHTTP {
			add(VerdictHTTPScript, true, shape)
			loud = true
		}
		if cross {
			add(VerdictCrossOriginScript, true, shape)
			loud = true
		}
		if !loud {
			add(VerdictSameOriginScript, false, shape)
		}
		if broad {
			add(VerdictBroadScope, false, shape)
		}
	}
}

// optionsObject returns the options object text after a
// register() script literal: "" when the call ends or the
// second argument is not an object literal. ok is false
// when the literal is glued to a dynamic expression
// (.method(), an operator), whose value is not the literal.
func optionsObject(body string, end int) (string, bool) {
	i := end
	for i < len(body) && (body[i] == ' ' || body[i] == '\t' ||
		body[i] == '\n' || body[i] == '\r') {
		i++
	}
	if i >= len(body) {
		return "", true
	}
	if body[i] == ')' {
		return "", true
	}
	if body[i] != ',' {
		return "", false
	}
	i++
	for i < len(body) && (body[i] == ' ' || body[i] == '\t' ||
		body[i] == '\n' || body[i] == '\r') {
		i++
	}
	if i >= len(body) || body[i] != '{' {
		return "", true // non-object options: scope unknown
	}
	depth := 0
	// An options object is small in real code; bounding
	// the scan keeps many unterminated options objects
	// from making the scan quadratic. A scope beyond
	// the bound is missed (quiet verdict only).
	const maxOptionsScan = 8192
	for j := i; j < len(body) && j-i <= maxOptionsScan; j++ {
		switch body[j] {
		case '\'', '"', '`':
			_, next, ok := parseJSString(body, j)
			if !ok {
				// Dynamic template or broken string:
				// step over the quote and keep scanning.
				continue
			}
			j = next - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return body[i : j+1], true
			}
		}
	}
	limitEnd := i + maxOptionsScan
	if limitEnd > len(body) {
		limitEnd = len(body)
	}
	return body[i:limitEnd], true
}

// scopeShape classifies the options object of a register()
// call as JavaScript evaluates it: top-level entries only,
// the last duplicate scope wins, a spread after scope makes
// it unknown, and a dynamic scope value is unknown. No
// scope is the browser default (the script's directory); an
// explicit scope resolving to the origin root is broad; a
// cross-origin scope, which a browser refuses, is not.
func scopeShape(page *url.URL, options string) (kind string, broad bool) {
	scope, known := scopeValue(options)
	if !known || strings.TrimSpace(scope) == "" {
		return "scope-default", false
	}
	resolved, cross, _, ok := classify(page, scope)
	if !ok || cross {
		return "scope-path", false
	}
	if resolved.Path == "" || resolved.Path == "/" {
		return "scope-root", true
	}
	return "scope-path", false
}

// scopeValue extracts the effective literal scope from an
// options object text, or known=false when there is none or
// it is dynamic/overridden by a spread.
func scopeValue(options string) (string, bool) {
	options = strings.TrimSpace(options)
	if len(options) < 2 || options[0] != '{' {
		return "", false
	}
	inner := options[1:]
	if strings.HasSuffix(inner, "}") {
		inner = inner[:len(inner)-1]
	}
	scope, known := "", false
	for _, entry := range splitTopLevel(inner) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "...") {
			// A spread may carry or override scope.
			scope, known = "", false
			continue
		}
		key, rest, ok := entryKey(entry)
		if !ok || key != "scope" {
			continue
		}
		value, end, ok := parseLiteralConcat(rest, 0)
		if !ok || strings.TrimSpace(rest[end:]) != "" {
			scope, known = "", false
			continue
		}
		scope, known = value, true
	}
	return scope, known
}

// splitTopLevel splits an object body on commas that are
// not inside nested braces/brackets or string literals.
func splitTopLevel(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', '`':
			_, next, ok := parseJSString(s, i)
			if ok {
				i = next - 1
			}
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// entryKey reads an object entry's key (identifier or
// quoted) and returns the value text after the colon.
func entryKey(entry string) (string, string, bool) {
	i := 0
	var key string
	if i < len(entry) && entry[i] == '[' {
		// Computed literal key: ['scope'], ["sco"+"pe"].
		value, end, ok := parseLiteralConcat(entry, i+1)
		if !ok {
			return "", "", false
		}
		j := end
		for j < len(entry) && (entry[j] == ' ' || entry[j] == '\t') {
			j++
		}
		if j >= len(entry) || entry[j] != ']' {
			return "", "", false
		}
		key, i = value, j+1
	} else if i < len(entry) && (entry[i] == '\'' || entry[i] == '"' ||
		entry[i] == '`') {
		value, end, ok := parseJSString(entry, i)
		if !ok {
			return "", "", false
		}
		key, i = value, end
	} else {
		for i < len(entry) && (entry[i] == '$' || entry[i] == '_' ||
			('a' <= entry[i] && entry[i] <= 'z') ||
			('A' <= entry[i] && entry[i] <= 'Z') ||
			('0' <= entry[i] && entry[i] <= '9')) {
			i++
		}
		if i == 0 {
			return "", "", false
		}
		key = entry[:i]
	}
	for i < len(entry) && (entry[i] == ' ' || entry[i] == '\t' ||
		entry[i] == '\n' || entry[i] == '\r') {
		i++
	}
	if i >= len(entry) || entry[i] != ':' {
		return "", "", false
	}
	return key, entry[i+1:], true
}

// isLoopback reports whether host is a loopback name or
// address, where browsers treat http as a secure context:
// localhost and subdomains, the whole 127/8 range in any
// WHATWG spelling, and ::1.
func isLoopback(host string) bool {
	return isLoopbackCanonical(host)
}

// classify resolves a literal reference against the page
// with browser URL cleanup, and judges cross-origin by
// canonical host:port (default ports and trailing dots
// fold, a non-default port is a different origin).
func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	ref = cleanURLRef(ref)
	// http:host/path with a scheme differing from the
	// page names that host (WHATWG special schemes);
	// same-scheme spelling is a relative path.
	if i := strings.Index(ref, ":"); i > 0 {
		scheme := strings.ToLower(ref[:i])
		rest := ref[i+1:]
		if (scheme == "http" || scheme == "https") &&
			!strings.HasPrefix(rest, "/") &&
			!strings.EqualFold(scheme, page.Scheme) {
			authority := rest
			if j := strings.IndexAny(authority, "/?#"); j >= 0 {
				authority = authority[:j]
			}
			if strings.Contains(authority, ".") ||
				strings.Contains(authority, ":") {
				ref = scheme + "://" + rest
			}
		}
	}
	u, err := url.Parse(decodePercentHost(ref))
	if err != nil {
		return nil, false, false, false
	}
	resolved = page.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false, false
	}
	if resolved.Host == "" {
		return nil, false, false, false
	}
	cross = canonicalHostPort(resolved) != canonicalHostPort(page)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http")
	return resolved, cross, downgrade, true
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := review28bParsePage(raw)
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
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, reviewSegment(seg))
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
