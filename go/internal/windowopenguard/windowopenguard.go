// Package windowopenguard inventories window.open call
// shapes in recorded HTML/JS bodies: the URL category
// and whether the features string severs the opener.
//
// Why it matters: a window opened cross-origin without
// noopener historically kept a window.opener handle
// back to this page (reverse tabnabbing — the new page
// navigates the original tab to a phishing clone), and
// an explicit "opener" feature re-enables that handle
// even in modern browsers, which otherwise imply
// noopener for _blank. A javascript: URL handed to
// window.open executes script in the opener's context
// when the target is same-origin/about:blank — a DOM
// sink shape. targetblank inventories _blank links;
// domsink inventories javascript: attributes; neither
// reads window.open calls.
//
// Verdicts:
//   - windowopen_javascript_url (loud): literal
//     javascript: URL argument.
//   - windowopen_cross_origin_no_noopener (loud):
//     literal cross-origin URL, features without
//     noopener/noreferrer (explicit opener included).
//   - windowopen_protected (quiet): noopener or
//     noreferrer in the features string — the good
//     shape, any origin.
//   - windowopen_same_origin (quiet): literal
//     same-origin/relative URL without noopener.
//   - windowopen_same_window (quiet): literal
//     _self/_parent/_top target — no new window, opener
//     irrelevant.
//   - windowopen_dynamic_url (quiet): non-literal URL
//     argument — origin unjudgeable from the recording.
//   - windowopen_other_scheme (quiet): literal
//     non-http(s) URL (about:blank included).
//
// Shapes carry category only — URLs, hosts and feature
// values are never recorded. Only executable code is
// scanned (JS script elements, handler attributes,
// javascript: URLs and script-allowed srcdoc; a non-HTML
// body is one script), so a call quoted in a comment,
// string or inert markup does not count. Signals, not
// findings: modern browsers imply noopener for _blank,
// and a dynamic URL may be constant-folded safe at
// runtime.
package windowopenguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictJavaScriptURL         = "windowopen_javascript_url"
	VerdictCrossOriginNoNoopener = "windowopen_cross_origin_no_noopener"
	VerdictProtected             = "windowopen_protected"
	VerdictSameOrigin            = "windowopen_same_origin"
	VerdictSameWindow            = "windowopen_same_window"
	VerdictDynamicURL            = "windowopen_dynamic_url"
	VerdictOtherScheme           = "windowopen_other_scheme"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// JavaScript identifiers are case-sensitive: WINDOW.open
// and window.Open are not window.open. Bracket access,
// bracket concatenation and optional chaining are
// normalised to dot form by lexJS before this runs, and
// unicode-escaped identifier characters are decoded
// there, so \u0077indow.open scans as the call a JS
// engine runs.
// qualifierChain also accepts frame qualifiers
// (review 2026-12-28b): frames/opener and indexed frames
// (frames[0], window[0]) are Window objects whose open
// is the same window.open.
const qualifierChain = `(?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])*(?:\s*\.\s*(?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])*)*`

var (
	// Direct calls, including a parenthesised qualifier
	// ((window).open(...)) and a parenthesised callee
	// ((window.open)(...), (window.open).call(...)).
	// Call kind is group 1, 2 or 3.
	directCallRe = regexp.MustCompile(
		`(?:\(\s*` + qualifierChain + `\s*\.\s*open(?:\s*\.\s*(call|apply))?\s*\)(?:\s*\.\s*(call|apply))?` +
			`|\(?\s*` + qualifierChain + `\s*\)?\s*\.\s*open(?:\s*\.\s*(call|apply))?)\s*\(`)
	// Alias bindings: declaration, a later declarator in
	// a comma list, or a plain assignment. The RHS must
	// be exactly the open function (optionally bound):
	// window.open.foo is some other value, not an alias.
	aliasFnRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|[,;]\s*|\b)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` +
			qualifierChain + `)\s*\.\s*open(?:\s*\.\s*bind\s*\(\s*(?:` +
			qualifierChain + `)\s*\))?\s*(?:;|,|\)|\n|$)`)
	aliasRecvRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|[,;]\s*|\b)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` +
			qualifierChain + `)\s*(?:;|,|\)|\n|$)`)
	destructureRe = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(` + qualifierChain + `)(?:[^A-Za-z0-9_$]|$)`)
	placeholderRe = regexp.MustCompile("^\x01([0-9]+)\x02$")
	featureEqRe   = regexp.MustCompile(`\s*=\s*`)
	schemeRe      = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
)

// boundaryBefore reports whether a match at i is not
// glued to a preceding identifier character or dot, so
// foo.window.open, $window.open and foo?.window.open
// (normalised to a dot) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c != ']' && c < 0x80
}

// firstQualifier returns the leading global-object name
// of a qualifier chain match, skipping a leading paren.
func firstQualifier(match string) string {
	match = strings.TrimLeft(match, "( \t\n\r")
	for _, name := range []string{"globalThis", "window", "parent", "frames", "self", "top"} {
		if strings.HasPrefix(match, name) {
			return name
		}
	}
	return ""
}

// shadowedQualifiers returns the global-object names the
// snippet binds itself (declaration, function/arrow
// parameter, catch or destructuring): a local window is
// not the platform window, while a qualified spelling
// through another global (globalThis.open) still counts.
// A declaration straight from a global
// (const window = globalThis.window) does not shadow.
var shadowDeclRes, shadowFromGlobalRes = func() (map[string]*regexp.Regexp, map[string]*regexp.Regexp) {
	decl := map[string]*regexp.Regexp{}
	fromGlobal := map[string]*regexp.Regexp{}
	for _, name := range []string{"window", "self", "globalThis", "top", "parent", "frames"} {
		decl[name] = regexcache.MustCompile(`\b(?:const|let|var|class|function|import|catch)\s*\(?\s*` + name + `\b` +
			`|\bfunction\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\b` + name + `\b` +
			`|\([^)]*\b` + name + `\b[^)]*\)\s*=>|\b` + name + `\s*=>` +
			`|\b(?:const|let|var)\s*\{[^}]*\b` + name + `\b[^}]*\}\s*=`)
		fromGlobal[name] = regexcache.MustCompile(`\b(?:const|let|var)\s+` + name +
			`\s*=\s*(?:` + qualifierChain + `)(?:\s*\.\s*` + name + `)?\s*(?:;|,|\)|$)`)
	}
	return decl, fromGlobal
}()

func shadowedQualifiers(code string) map[string]bool {
	out := map[string]bool{}
	for name, decl := range shadowDeclRes {
		matches := decl.FindAllStringIndex(code, -1)
		if len(matches) == 0 {
			continue
		}
		if len(matches) == 1 && shadowFromGlobalRes[name].MatchString(code) {
			continue
		}
		out[name] = true
	}
	return out
}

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

// Entry is one aggregated windowopenguard signal. Shapes
// carries category only — never URLs or hosts.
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
	e = review28bCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictJavaScriptURL:
		return fmt.Sprintf("%s %s calls window.open with a javascript: URL (%s) — script execution in the opener context when the target inherits it; %d hit(s), identities %s, statuses %v — signal only: confirm the call is reachable; fix if confirmed: navigate to a real URL and run code directly, never via a javascript: window",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginNoNoopener:
		return fmt.Sprintf("%s %s calls window.open cross-origin without noopener (%s) — reverse-tabnabbing shape, live on older browsers and wherever opener is explicit; %d hit(s), identities %s, statuses %v — signal only: modern browsers imply noopener for _blank; fix if confirmed: add \"noopener,noreferrer\" to the features string",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictProtected:
		return fmt.Sprintf("%s %s calls window.open with noopener/noreferrer (%s) — the opener is severed; the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOrigin:
		return fmt.Sprintf("%s %s calls window.open with a same-origin URL and no noopener (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameWindow:
		return fmt.Sprintf("%s %s calls window.open into the same window/frame (%s) — no new window, opener irrelevant; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDynamicURL:
		return fmt.Sprintf("%s %s calls window.open with a non-literal URL (%s) — origin unjudgeable from the recording; %d hit(s), identities %s, statuses %v — signal only: confirm user input cannot steer it cross-origin or to javascript:",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s calls window.open with a non-http(s) URL (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories window.open shapes in served
// bodies, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, origin, template, verdict string, loud bool, shape string) {
		method := review28bMethod(ex.Method)
		// Aggregation scopes to one origin: the same
		// template on two origins is two entries, never
		// one pooled hit/identity/status set.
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
		if label := review28bLabel(ex.IdentityLabel); label != "" {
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
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		origin := strings.ToLower(page.Scheme) + "://" +
			canonicalHost(page) + ":" + effectivePort(page)
		scan(ex, body, page, func(verdict string, loud bool, shape string) {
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
		// Origin-scoped entries can tie on every field
		// above; break the tie on content so the order
		// does not follow map iteration.
		if a, b := strings.Join(out[i].Identities, "\x00"),
			strings.Join(out[j].Identities, "\x00"); a != b {
			return a < b
		}
		if a, b := strings.Join(out[i].Shapes, "\x00"),
			strings.Join(out[j].Shapes, "\x00"); a != b {
			return a < b
		}
		return out[i].Hits < out[j].Hits
	})
	return out
}

// snippetsFor returns the executable JS snippets of one
// recorded response. A recorded Content-Type decides the
// surface when present (JSON/plain/CSS bodies are data,
// not code, however code-shaped their text); otherwise
// extractJS decides from the body itself.
func snippetsFor(ex models.Exchange, body string) []string {
	ct := ""
	for _, h := range ex.ResponseHeaders {
		if strings.EqualFold(h.Name, "content-type") && h.Present {
			ct = strings.ToLower(h.Value)
			break
		}
	}
	switch {
	case strings.Contains(ct, "json"),
		strings.Contains(ct, "text/plain"),
		strings.Contains(ct, "text/css"):
		return nil
	case strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "ecmascript"):
		return []string{body}
	}
	return extractJS(body)
}

// scan inventories one body over its executable JS
// snippets only (lex.go), lexed so quoted or commented
// code is inert.
func scan(ex models.Exchange, body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range snippetsFor(ex, body) {
		if !snippetMayMatch(snippet) {
			continue
		}
		code, literals := lexJS(snippet)
		code = review29Normalize(code, literals)
		scanCode(code, literals, page, add)
	}
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no "pen" fragment, no unicode/hex escape and no
// literal concatenation cannot contain a listed shape
// (escape- and concat-spelled keywords carry one of
// those markers), so large benign bodies skip the lexer.
func snippetMayMatch(snippet string) bool {
	if strings.Contains(snippet, "pen") ||
		strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, `\x`) {
		return true
	}
	return strings.Contains(snippet, "+") &&
		strings.ContainsAny(snippet, "'\"`")
}

func scanCode(code string, literals []string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	shadowed := shadowedQualifiers(code)
	closes := matchingCloses(code)
	var constEvents []constEvent
	record := func(open int, callKind string) {
		close, ok := closes[open]
		if !ok || close-open > maxArgScan {
			return // unbalanced or oversize: not a readable call
		}
		args, ok := splitArgs(code[open+1 : close+1])
		if !ok {
			return
		}
		args = shiftCallArgs(args, callKind)
		var consts map[string]string
		if len(args) > 2 && identRe.MatchString(strings.TrimSpace(args[2])) {
			if constEvents == nil {
				constEvents = constStringEvents(code)
			}
			consts = constStringBindings(constEvents, literals, open)
		}
		verdict, loud, shape := classifyCall(page, args, literals, consts)
		add(verdict, loud, shape)
	}
	for _, m := range directCallRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) ||
			shadowed[firstQualifier(code[m[0]:m[1]])] {
			continue
		}
		callKind := ""
		for _, g := range []int{2, 4, 6} {
			if m[g] >= 0 {
				callKind = code[m[g]:m[g+1]]
				break
			}
		}
		record(m[1]-1, callKind)
	}
	scanAliases(code, shadowed, record)
}

// shiftCallArgs adapts .call/.apply argument lists to
// the plain window.open argument list: call drops the
// thisArg, apply unpacks its array literal (a non-array
// apply argument is dynamic).
func shiftCallArgs(args []string, callKind string) []string {
	switch callKind {
	case "call":
		if len(args) == 0 {
			return args
		}
		return args[1:]
	case "apply":
		if len(args) < 2 {
			return nil
		}
		inner := strings.TrimSpace(args[1])
		if len(inner) < 2 || inner[0] != '[' || inner[len(inner)-1] != ']' {
			return []string{"\x00dynamic"}
		}
		elems, ok := splitArgs(inner[1:len(inner)-1] + ")")
		if !ok {
			return []string{"\x00dynamic"}
		}
		if len(elems) == 1 && strings.TrimSpace(elems[0]) == "" {
			return nil
		}
		return elems
	}
	return args
}

// scanAliases records calls through bindings of the
// platform open function or window object:
// const o = window.open; o(url), const w = window;
// w.open(url), const {open: o} = globalThis; o(url).
// A use before the definition, or after the binding is
// reassigned, does not count.
func scanAliases(code string, shadowed map[string]bool,
	record func(open int, callKind string)) {
	type alias struct {
		name string
		fn   bool // bound to open itself, not the window
		def  int  // index just past the definition
	}
	var aliases []alias
	seen := map[string]bool{}
	addAlias := func(name string, fn bool, def int) {
		if name == "" || seen[name] || len(aliases) >= 64 {
			return
		}
		switch name {
		case "window", "self", "globalThis", "top", "parent", "frames":
			return
		}
		seen[name] = true
		aliases = append(aliases, alias{name, fn, def})
	}
	for _, m := range aliasFnRe.FindAllStringSubmatchIndex(code, -1) {
		// x.o = window.open binds a property, not o.
		if m[2] > 0 && code[m[2]-1] == '.' {
			continue
		}
		if !shadowed[firstQualifier(code[m[4]:m[5]])] {
			addAlias(code[m[2]:m[3]], true, m[1])
		}
	}
	for _, m := range aliasRecvRe.FindAllStringSubmatchIndex(code, -1) {
		if m[2] > 0 && code[m[2]-1] == '.' {
			continue
		}
		if !shadowed[firstQualifier(code[m[4]:m[5]])] {
			addAlias(code[m[2]:m[3]], false, m[1])
		}
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed[firstQualifier(code[m[4]:m[5]])] {
			continue
		}
		for _, prop := range strings.Split(code[m[2]:m[3]], ",") {
			name, target, found := strings.Cut(prop, ":")
			name, _, _ = strings.Cut(name, "=")
			name = strings.TrimSpace(name)
			if name != "open" {
				continue
			}
			target, _, _ = strings.Cut(target, "=")
			target = strings.TrimSpace(target)
			if !found {
				target = "open"
			}
			if identRe.MatchString(target) {
				addAlias(target, true, m[1])
			}
		}
	}
	// Alias chains (review 2026-12-29b): a copy of a
	// tracked alias is the same binding, provided the
	// copy is made after the source definition and
	// before the source is rebound.
	firstReassignOf := func(a alias) int {
		reassignRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) +
			`\s*(\+\+|--|[-+*/%&|^]=|=)`)
		for _, loc := range reassignRe.FindAllStringSubmatchIndex(code[a.def:], -1) {
			if code[a.def+loc[2]:a.def+loc[3]] == "=" {
				after := a.def + loc[1]
				if after < len(code) &&
					(code[after] == '=' || code[after] == '>') {
					continue // comparison or arrow
				}
			}
			return a.def + loc[0]
		}
		return -1
	}
	for changed := true; changed; {
		changed = false
		for _, src := range aliases {
			copyRe := regexcache.MustCompile(
				`(?:\b(?:const|let|var)\s+|[,;]\s*|\b)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
					regexp.QuoteMeta(src.name) + `\s*(?:;|,|\)|\n|$)`)
			rebound := firstReassignOf(src)
			for _, m := range copyRe.FindAllStringSubmatchIndex(code, -1) {
				name := code[m[2]:m[3]]
				if name == src.name || m[0] < src.def ||
					(m[2] > 0 && code[m[2]-1] == '.') ||
					(rebound >= 0 && m[0] > rebound) {
					continue
				}
				before := len(aliases)
				addAlias(name, src.fn, m[1])
				if len(aliases) > before {
					changed = true
				}
			}
		}
	}
	for _, a := range aliases {
		var useRe *regexp.Regexp
		if a.fn {
			useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) +
				`(?:\s*\.\s*(call|apply))?\s*\(`)
		} else {
			useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) +
				`\s*\.\s*open(?:\s*\.\s*(call|apply))?\s*\(`)
		}
		reassignRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) +
			`\s*(\+\+|--|[-+*/%&|^]=|=)`)
		// The first reassignment after the definition,
		// found in one pass: rescanning the prefix for
		// every use made a body full of alias calls
		// quadratic (tens of seconds at the scan cap).
		firstReassign := -1
		for _, loc := range reassignRe.FindAllStringSubmatchIndex(code[a.def:], -1) {
			if code[a.def+loc[2]:a.def+loc[3]] == "=" {
				after := a.def + loc[1]
				if after < len(code) &&
					(code[after] == '=' || code[after] == '>') {
					continue // comparison or arrow
				}
			}
			firstReassign = a.def + loc[0]
			break
		}
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] < a.def || !boundaryBefore(code, m[0]) {
				continue
			}
			if firstReassign >= 0 && m[0] > firstReassign {
				continue
			}
			callKind := ""
			if m[2] >= 0 {
				callKind = code[m[2]:m[3]]
			}
			record(m[1]-1, callKind)
		}
	}
}

// matchingCloses maps each opening bracket offset to its
// matching closing bracket offset in one stack pass, so
// checking thousands of nested/unbalanced calls stays
// linear. Bracket types are not distinguished.
func matchingCloses(code string) map[int]int {
	closes := map[int]int{}
	var stack []int
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			stack = append(stack, i)
		case ')', ']', '}':
			if len(stack) > 0 {
				closes[stack[len(stack)-1]] = i
				stack = stack[:len(stack)-1]
			}
		}
	}
	return closes
}

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// parsePage parses a recorded page URL, percent-decoding
// a host Go's parser would reject (browsers decode it).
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

// splitArgs splits a call argument list starting just
// after "(", respecting quotes and nesting. ok is false
// when no closing paren is found.
// maxArgScan bounds one call's argument window, so a
// body full of unbalanced calls cannot make the scan
// quadratic.
const maxArgScan = 8192

func splitArgs(rest string) ([]string, bool) {
	if len(rest) > maxArgScan {
		rest = rest[:maxArgScan]
	}
	args := []string{}
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')':
			if depth == 0 {
				args = append(args, rest[start:i])
				return args, true
			}
			depth--
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				args = append(args, rest[start:i])
				start = i + 1
			}
		}
	}
	return nil, false
}

// literalArg returns the string value of a quoted
// literal argument, decoding JS escapes. ok is false for
// expressions (including literal concatenation and
// template literals carrying ${} interpolation). A
// comment before the literal does not make it dynamic.
func literalArg(arg string) (string, bool) {
	s := stripArgComments(arg)
	if s == "" {
		return "", false
	}
	value, rest, ok := parseStringLiteral(s)
	if !ok || stripArgComments(rest) != "" {
		return "", false
	}
	return value, true
}

// stripArgComments removes whitespace and JS comments
// around an argument.
func stripArgComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		switch {
		case strings.HasPrefix(s, "/*"):
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return s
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

// parseStringLiteral reads one JS string literal at the
// start of s, returning its decoded value and the rest.
func parseStringLiteral(s string) (string, string, bool) {
	if s == "" || (s[0] != '\'' && s[0] != '"' && s[0] != '`') {
		return "", s, false
	}
	quote := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == quote {
			return b.String(), s[i+1:], true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", s, false
		}
		if quote != '`' && c == '\n' {
			return "", s, false
		}
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			switch {
			case n == 'n':
				b.WriteByte('\n')
				i++
			case n == 'r':
				b.WriteByte('\r')
				i++
			case n == 't':
				b.WriteByte('\t')
				i++
			case n == '\n' || n == '\r':
				i++
			case n == 'u':
				if r, used, ok := decodeUnicodeEscape(s[i:]); ok {
					b.WriteRune(r)
					i += used - 1
				} else {
					b.WriteByte(n)
					i++
				}
			case n == 'x' && i+3 < len(s):
				hi, ok1 := hexDigit(s[i+2])
				lo, ok2 := hexDigit(s[i+3])
				if ok1 && ok2 {
					b.WriteByte(byte(hi*16 + lo))
					i += 3
				} else {
					b.WriteByte(n)
					i++
				}
			default:
				b.WriteByte(n)
				i++
			}
			continue
		}
		b.WriteByte(c)
	}
	return "", s, false
}

// argLiteral resolves a lexed argument that is exactly
// one string/template placeholder (optionally
// parenthesised), or a concatenation of placeholders
// only — "https://partner" + ".example.net" folds to
// the literal a browser passes. A concatenation glued
// to any dynamic part, and interpolated templates, are
// expressions, not literals; an unterminated literal
// carries a NUL marker and never poses as a value.
func argLiteral(arg string, literals []string) (string, bool) {
	arg = strings.TrimSpace(arg)
	for len(arg) >= 2 && arg[0] == '(' && arg[len(arg)-1] == ')' {
		// Strip only a paren pair wrapping the whole
		// argument, not ("a") + ("b")'s outer pair.
		depth, wraps := 0, true
		for i := 0; i < len(arg); i++ {
			switch arg[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(arg)-1 {
					wraps = false
				}
			}
		}
		if !wraps || depth != 0 {
			break
		}
		arg = strings.TrimSpace(arg[1 : len(arg)-1])
	}
	var value strings.Builder
	for _, part := range strings.Split(arg, "+") {
		part = strings.TrimSpace(part)
		for len(part) >= 2 && part[0] == '(' && part[len(part)-1] == ')' {
			part = strings.TrimSpace(part[1 : len(part)-1])
		}
		m := placeholderRe.FindStringSubmatch(part)
		if m == nil {
			return "", false
		}
		partValue := literalValue(literals, m[1])
		if strings.Contains(partValue, "\x00") {
			return "", false
		}
		value.WriteString(partValue)
	}
	return value.String(), true
}

// classifyCall judges one window.open call's arguments.
func classifyCall(page *url.URL, args []string, literals []string,
	consts map[string]string) (string, bool, string) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return VerdictOtherScheme, false, "no-url-argument"
	}
	rawURL, isLiteral := argLiteral(args[0], literals)
	if !isLiteral {
		return VerdictDynamicURL, false, "dynamic-url"
	}
	features := ""
	if len(args) > 2 {
		if f, ok := argLiteral(args[2], literals); ok {
			features = strings.ToLower(f)
		} else if f, ok := consts[strings.TrimSpace(args[2])]; ok {
			// const f = "noopener" held in a tracked
			// constant (review 2026-12-28d).
			features = strings.ToLower(f)
		}
	}
	protected := featureBool(features, "noopener") ||
		featureBool(features, "noreferrer")
	explicitOpener := featureBool(features, "opener") && !protected

	trimmed := cleanURLLiteral(rawURL)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "javascript:") {
		return VerdictJavaScriptURL, true, "javascript-url"
	}
	if len(args) > 1 {
		if target, ok := argLiteral(args[1], literals); ok {
			// Browsing-context keywords match exactly
			// (case-insensitively): "_self " with a
			// trailing space is a named context.
			switch strings.ToLower(target) {
			case "_self", "_parent", "_top":
				return VerdictSameWindow, false,
					"target:" + strings.ToLower(target)
			}
		}
	}
	origin := originRelation(page, trimmed) // same|cross|other|blank
	switch {
	case protected:
		if origin == "same" || origin == "cross" {
			return VerdictProtected, false, origin + "-origin:noopener"
		}
		return VerdictProtected, false, origin + ":noopener"
	case origin == "cross":
		shape := "cross-origin:no-noopener"
		if explicitOpener {
			shape = "cross-origin:explicit-opener"
		}
		return VerdictCrossOriginNoNoopener, true, shape
	case origin == "same":
		return VerdictSameOrigin, false, "same-origin:no-noopener"
	default:
		return VerdictOtherScheme, false, origin + "-scheme"
	}
}

// featureBool reports the boolean value of a named
// window-features token: comma/semicolon/whitespace
// separated, case-insensitive (the caller lower-cases),
// "noopener", "noopener=yes" and "noopener=1" are true,
// "noopener=false"/"noopener=0" are false, and a later
// duplicate token wins, as in the tokenized-features map
// browsers build.
func featureBool(features, name string) bool {
	features = featureEqRe.ReplaceAllString(features, "=")
	value, present := false, false
	for _, tok := range strings.FieldsFunc(features, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' ||
			r == '\n' || r == '\r' || r == '\f'
	}) {
		tokName, tokValue, _ := strings.Cut(tok, "=")
		if tokName != name {
			continue
		}
		present = true
		switch tokValue {
		case "", "yes", "true":
			value = true
		default:
			n, err := strconv.Atoi(tokValue)
			value = err == nil && n != 0
		}
	}
	return present && value
}

// originRelation classifies a literal URL against the
// page origin: "same", "cross", "other" (non-http(s))
// or "blank" (empty/about:blank). Browser URL rules
// apply: a same-scheme "https:host/path" is a relative
// path on the page origin, a cross-scheme "http:host"
// names that host, slash/backslash authorities name a
// host, and loopback spellings (127.1, 0x7f000001,
// 2130706433, [::1], localhost.) are one host.
func originRelation(page *url.URL, raw string) string {
	if raw == "" || strings.EqualFold(raw, "about:blank") {
		return "blank"
	}
	pageScheme := strings.ToLower(page.Scheme)
	authority := func(scheme, rest string) string {
		u, err := url.Parse(decodePercentHost(scheme + "://" + rest))
		if err != nil || u.Host == "" {
			return "other"
		}
		if scheme == pageScheme &&
			canonicalHost(page) == canonicalHost(u) &&
			effectivePort(page) == effectivePort(u) {
			return "same"
		}
		return "cross"
	}
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			return "other"
		}
		rest := raw[len(m[0]):]
		switch {
		case strings.HasPrefix(rest, "//"):
			// https://host and https:///host name host
			// as the authority.
			return authority(scheme, strings.TrimLeft(rest, "/"))
		case scheme == pageScheme:
			// https:host/path and https:/host/path are
			// relative paths on the page origin; only
			// a double slash introduces an authority
			// for a same-scheme reference.
			return "same"
		default:
			// A cross-scheme http:host or http:/host
			// names that host as the authority.
			return authority(scheme, strings.TrimLeft(rest, "/"))
		}
	}
	if strings.HasPrefix(raw, "//") {
		return authority(pageScheme, raw[2:])
	}
	return "same" // relative URL
}

// decodePercentHost percent-decodes the host part of an
// authority (browsers do; net/url rejects it), leaving
// userinfo and port untouched.
func decodePercentHost(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	prefix, rest := raw[:schemeEnd+3], raw[schemeEnd+3:]
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, authority = authority[:i+1], authority[i+1:]
	}
	host, port := authority, ""
	if i := strings.LastIndex(authority, ":"); i >= 0 &&
		!strings.Contains(authority[i:], "]") {
		host, port = authority[:i], authority[i:]
	}
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	return prefix + userinfo + host + port + tail
}

// canonicalHost folds host spellings a browser treats as
// one host: case, fullwidth forms, a trailing dot,
// percent-encoding, punycode (review 2026-12-28c),
// WHATWG IPv4 spellings and loopback names/addresses.
func canonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61:
			return '.'
		}
		return r
	}, host)
	host = strings.TrimSuffix(host, ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(host, ".")
	host = review28cDecodePunycodeHosts(host)
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone is not part of the origin
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if canonical, ok := canonicalIPv4(host); ok {
		host = canonical
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "::1" || strings.HasPrefix(host, "127.") {
		host = "localhost"
	}
	return host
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

// cleanURLLiteral applies browser URL cleanup: tab/LF/CR
// removed anywhere, leading/trailing C0 controls and
// space stripped (NBSP stays), and backslash authorities
// read as slashes for special schemes.
func cleanURLLiteral(raw string) string {
	cleaned := perfReplacer1.
		Replace(strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' }))
	lower := strings.ToLower(cleaned)
	if strings.HasPrefix(lower, "https:") || strings.HasPrefix(lower, "http:") {
		return strings.ReplaceAll(cleaned, "\\", "/")
	}
	if len(cleaned) >= 2 && (cleaned[0] == '/' || cleaned[0] == '\\') &&
		(cleaned[1] == '/' || cleaned[1] == '\\') {
		return "//" + strings.ReplaceAll(cleaned[2:], "\\", "/")
	}
	if strings.HasPrefix(cleaned, "\\") {
		return "/" + cleaned[1:]
	}
	return cleaned
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		normalized := strings.TrimLeft(p, "0")
		if normalized == "" {
			normalized = "0"
		}
		return normalized
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
		// Percent-decoded control/format characters in
		// a segment must not inject lines into a detail
		// or split one page into two templates.
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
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
