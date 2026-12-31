// Package midiguard inventories Web MIDI shapes in recorded
// HTML/JS bodies: navigator.requestMIDIAccess, sysex:true inside
// that call, statechange on a tracked MIDIAccess.
//
// Why it matters: MIDI access reaches instruments and controllers and was a
// fingerprinting vector; sysex access can reflash device
// firmware, so the shape is inventoried and browsers gate it
// behind secure contexts and permission.
//
// Verdicts:
//   - midiguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - midiguard_request_access (quiet): requestMIDIAccess shape.
//   - midiguard_sysex (loud): sysex:true inside a
//     requestMIDIAccess call — firmware-level access.
//   - midiguard_state_change (quiet): statechange listener or
//     onstatechange handler on a tracked MIDIAccess.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package midiguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext = "midiguard_insecure_context"
	VerdictRequestAccess   = "midiguard_request_access"
	VerdictSysex           = "midiguard_sysex"
	VerdictStateChange     = "midiguard_state_change"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated midiguard signal. Shapes carries
// category shapes only — never values or URLs.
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
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if !(e.Verdict == VerdictInsecureContext ||
		e.Verdict == VerdictRequestAccess ||
		e.Verdict == VerdictSysex ||
		e.Verdict == VerdictStateChange) {
		return fmt.Sprintf("%s %s carries an unjudged midiguard verdict (%s) — no shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web MIDI (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web MIDI (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web MIDI shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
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
			key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     reviewOriginKey(ex.URL),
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
	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

var (
	midiRequestRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*requestMIDIAccess\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	midiFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s+\\(?\\s*(?:(?:window|globalThis|self)\\s*\\.\\s*)?navigator\\b")
	// midiSysexRe matches a sysex key (identifier or
	// quoted) set true (or minified !0) — only ever
	// applied inside a requestMIDIAccess argument, at
	// the options object's own brace depth, so an
	// unrelated {sysex:true} elsewhere stays inert.
	midiSysexRe = regexp.MustCompile(
		"(?:\\bsysex|\x01([0-9]+)\x02|\\.sysex)\\s*:\\s*(!\\s*0\\b|true\\b|!\\s*1\\b|false\\b|.)")
	// midiInstanceRe tracks variables holding a
	// MIDIAccess, so their statechange shape counts
	// while a generic onstatechange stays inert.
	midiInstanceRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s*)?\(?\s*` + navigatorQualifier + `\s*\.\s*requestMIDIAccess\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	// midiFnAliasRe / midiDestructureRe track the request
	// function taken off navigator, so a later bare call
	// (with its sysex shape) still inventories.
	midiFnAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\s*\.\s*requestMIDIAccess\b`)
	midiDestructureRe = regexp.MustCompile(
		`\{\s*requestMIDIAccess(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*` + navigatorQualifier + `\b`)
	// Qualified-only variants, used when a local
	// navigator shadows the global: only
	// window/globalThis/self.navigator is the API.
	midiRequestQualifiedRe = regexp.MustCompile(
		qualifiedNavigator + `\s*\.\s*requestMIDIAccess\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	midiFeatureQualifiedRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s+\\(?\\s*(?:window|globalThis|self)\\s*\\.\\s*navigator\\b")
	midiInstanceQualifiedRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s*)?\(?\s*` + qualifiedNavigator + `\s*\.\s*requestMIDIAccess\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	midiFnAliasQualifiedRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + qualifiedNavigator + `\s*\.\s*requestMIDIAccess\b`)
	midiDestructureQualifiedRe = regexp.MustCompile(
		`\{\s*requestMIDIAccess(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*` + qualifiedNavigator + `\b`)
	navigatorRealAssignRe = regexp.MustCompile(
		`^(?:var|let|const)\s+navigator\s*=\s*(?:window|globalThis|self)\s*\.\s*navigator\b`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string, loud bool) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, loud, shape)
		}
	}
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet, "IDI", "ccess", "ysex", "tatechange") {
			continue
		}
		code, literals := lexJSStringEval29(snippet)
		code = reviewCNormalize(code, literals)
		code = normalize20261229b(code, literals)
		// A locally declared navigator shadows the
		// global: only global-qualified shapes count.
		requestRe, featureRe := midiRequestRe, midiFeatureRe
		navQualifierForAlias := navigatorQualifier
		fnAliasRe, destructureRe := midiFnAliasRe, midiDestructureRe
		instanceRe := midiInstanceRe
		if shadowedName(code, "navigator", navigatorRealAssignRe) {
			requestRe, featureRe = midiRequestQualifiedRe, midiFeatureQualifiedRe
			fnAliasRe, destructureRe = midiFnAliasQualifiedRe, midiDestructureQualifiedRe
			instanceRe = midiInstanceQualifiedRe
			navQualifierForAlias = qualifiedNavigator
		}
		for _, m := range requestRe.FindAllStringIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			emit(VerdictRequestAccess, "requestMIDIAccess", false)
			if sysexRequested(code[m[1]:], literals) {
				emit(VerdictSysex, "sysex:true", true)
			}
		}
		for _, m := range featureRe.FindAllStringSubmatchIndex(code, -1) {
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			if name == "requestMIDIAccess" && boundaryBefore(code, m[0]) &&
				receiverEndsHere(code, m[1]) {
				emit(VerdictRequestAccess, "requestMIDIAccess", false)
			}
		}
		fnAliases := map[string][]int{}
		for _, m := range fnAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "(") ||
				strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
				continue
			}
			alias := code[m[2]:m[3]]
			fnAliases[alias] = append(fnAliases[alias], m[1])
		}
		for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
			if !receiverEndsHere(code, m[1]) {
				continue
			}
			nav := strings.LastIndex(code[m[0]:m[1]], "navigator")
			if nav < 0 {
				continue
			}
			start := m[0] + nav
			prefix := strings.TrimSpace(code[:start])
			for _, q := range []string{"window.", "globalThis.", "self."} {
				if strings.HasSuffix(prefix, q) {
					start = strings.LastIndex(code[:start], strings.TrimSuffix(q, "."))
				}
			}
			if !boundaryBefore(code, start) {
				continue
			}
			alias := "requestMIDIAccess"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			fnAliases[alias] = append(fnAliases[alias], m[1])
		}
		for alias, defEnds := range fnAliases {
			callRe := regexcache.MustCompile(regexp.QuoteMeta(alias) + `\s*\(`)
			for _, m := range callRe.FindAllStringIndex(code, -1) {
				if !boundaryBefore(code, m[0]) ||
					!aliasUseValidAny(code, alias, defEnds, m[0]) {
					continue
				}
				emit(VerdictRequestAccess, "requestMIDIAccess", false)
				if sysexRequested(code[m[1]:], literals) {
					emit(VerdictSysex, "sysex:true", true)
				}
			}
		}
		// A navigator alias (const n = navigator, including
		// the array-destructured spelling folded by
		// reviewCNormalize) is the same object.
		navAliasRe := regexcache.MustCompile(
			`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navQualifierForAlias + `\b`)
		navAliases := map[string][]int{}
		for _, m := range navAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
				strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
				continue
			}
			alias := code[m[2]:m[3]]
			if alias != "navigator" {
				navAliases[alias] = append(navAliases[alias], m[1])
			}
		}
		for alias, defEnds := range navAliases {
			callRe := regexcache.MustCompile(regexp.QuoteMeta(alias) +
				`\s*\.\s*requestMIDIAccess\s*(?:\.\s*(?:call|apply)\s*)?\(`)
			for _, m := range callRe.FindAllStringIndex(code, -1) {
				if !boundaryBefore(code, m[0]) ||
					!aliasUseValidAny(code, alias, defEnds, m[0]) {
					continue
				}
				emit(VerdictRequestAccess, "requestMIDIAccess", false)
				if sysexRequested(code[m[1]:], literals) {
					emit(VerdictSysex, "sysex:true", true)
				}
			}
		}
		instances := map[string][]int{}
		for _, m := range instanceRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && !memberAfterCall(code, m[1]-1) {
				instance := code[m[2]:m[3]]
				instances[instance] = append(instances[instance], m[1])
			}
		}
		for instance, defEnds := range instances {
			handlerRe := regexcache.MustCompile(regexp.QuoteMeta(instance) + `\s*\.\s*onstatechange\s*=`)
			for _, hm := range handlerRe.FindAllStringIndex(code, -1) {
				// Assignment only: == and => are not.
				if hm[1] < len(code) && (code[hm[1]] == '=' || code[hm[1]] == '>') {
					continue
				}
				if boundaryBefore(code, hm[0]) &&
					aliasUseValidAny(code, instance, defEnds, hm[0]) {
					emit(VerdictStateChange, "MIDIAccess.statechange", false)
				}
			}
			listenerRe := regexcache.MustCompile(regexp.QuoteMeta(instance) +
				`\s*\.\s*addEventListener\s*\(\s*` +
				"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
			for _, lm := range listenerRe.FindAllStringSubmatchIndex(code, -1) {
				if !boundaryBefore(code, lm[0]) ||
					!aliasUseValidAny(code, instance, defEnds, lm[0]) {
					continue
				}
				name := ""
				for _, p := range placeholderRe.FindAllStringSubmatch(code[lm[2]:lm[3]], -1) {
					name += literalValue(literals, p[1])
				}
				if name == "statechange" {
					emit(VerdictStateChange, "MIDIAccess.statechange", false)
				}
			}
		}
	}
}

// sysexRequested reports whether the argument list
// starting just after requestMIDIAccess's opening paren
// is an options object literal carrying sysex:true at
// its own top level. A sysex key inside a nested call,
// array or sub-object is some other object's option;
// duplicate keys resolve last-wins, and a later spread
// or non-literal value makes the result unprovable, so
// the loud verdict stays off.
func sysexRequested(rest string, literals []string) bool {
	depth := 1
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
				i = len(rest)
			}
		}
	}
	args := strings.TrimSpace(rest[:end])
	if !strings.HasPrefix(args, "{") {
		return false
	}
	sysex := false
	seen := false
	for _, m := range midiSysexRe.FindAllStringSubmatchIndex(args, -1) {
		if m[2] >= 0 && literalValue(literals, args[m[2]:m[3]]) != "sysex" {
			continue
		}
		brace, paren, bracket := 0, 0, 0
		for i := 0; i < m[0]; i++ {
			switch args[i] {
			case '{':
				brace++
			case '}':
				brace--
			case '(':
				paren++
			case ')':
				paren--
			case '[':
				bracket++
			case ']':
				bracket--
			}
		}
		if brace != 1 || paren != 0 || bracket != 0 {
			continue
		}
		seen = true
		switch value := strings.ReplaceAll(args[m[4]:m[5]], " ", ""); value {
		case "true", "!0":
			sysex = true
		default:
			// false, !1 or any non-literal value: the
			// last word is not a proven true.
			sysex = false
		}
		// A spread after this entry could override it.
		if sysex && spreadAfter(args, m[1]) {
			sysex = false
		}
	}
	return seen && sysex
}

// spreadAfter reports whether a top-level spread entry
// follows position i in an options object literal.
func spreadAfter(args string, i int) bool {
	brace, paren, bracket := 1, 0, 0
	for ; i < len(args); i++ {
		switch args[i] {
		case '{':
			brace++
		case '}':
			brace--
			if brace == 0 {
				return false
			}
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '.':
			if brace == 1 && paren == 0 && bracket == 0 &&
				strings.HasPrefix(args[i:], "...") {
				return true
			}
		}
	}
	return false
}

// navigatorQualifier is navigator, optionally qualified
// by the global object (window., globalThis. or self.);
// bracket access is normalised to dot form by lexJS.
const navigatorQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?navigator`

// qualifiedNavigator is navigator reached through the
// global object, past any local shadow.
const qualifiedNavigator = `(?:window|globalThis|self)\s*\.\s*navigator`

// boundaryBefore reports whether a match at i is not glued
// to a preceding identifier character or dot, so lookalike
// identifiers and member expressions (foo.Name) stay inert.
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

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines into a
// rendered detail: control/format characters drop,
// every unicode space folds to one ASCII space.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it, so
// padded spellings aggregate together.
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
}

// receiverEndsHere reports whether a feature-test
// receiver ending at i really ends there: a following
// member access ('x' in navigator.foo) tests a
// different object and stays inert.
func receiverEndsHere(code string, i int) bool {
	rest := strings.TrimSpace(code[i:])
	return !strings.HasPrefix(rest, ".") &&
		!strings.HasPrefix(rest, "[")
}

// memberAfterCall reports whether the call whose
// opening paren is at open is followed by a member
// access or index, so the assigned value is a member
// of the result, not the result itself.
func memberAfterCall(code string, open int) bool {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				rest := strings.TrimSpace(code[i+1:])
				return strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "[")
			}
		}
	}
	return false
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no keyword fragment and no unicode escape
// cannot contain a listed shape (every escape-spelled
// keyword carries a \u), so large benign bodies skip
// the lexer entirely.
func snippetMayMatch(snippet string, fragments ...string) bool {
	if strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, "'+") || strings.Contains(snippet, "+'") ||
		strings.Contains(snippet, `"+`) || strings.Contains(snippet, `+"`) {
		// Escape-spelled and literal-concatenated
		// keywords carry no plain fragment.
		return true
	}
	for _, fragment := range fragments {
		if strings.Contains(snippet, fragment) {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = foldHost(host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		// Non-final parts are single bytes; the final
		// part fills the remaining bytes.
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
}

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

// shadowedName reports whether name is locally declared
// in the snippet (import, class/function/var/let/const,
// parameter, catch binding or destructuring binding), so
// a bare use is the local value, not the browser global.
// A declaration initialised from the real global
// (matched by realAssign, anchored at the declaration)
// is not a shadow. Snippet-level: a parameter shadow
// suppresses bare uses snippet-wide, preferring a missed
// quiet signal over a loud false positive.
func shadowedName(code, name string, realAssign *regexp.Regexp) bool {
	if !strings.Contains(code, name) {
		return false
	}
	q := regexp.QuoteMeta(name)
	if importBindsName(code, name) {
		return true
	}
	if regexcache.MustCompile(`\b(?:class|function)\s+` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`\bcatch\s*\(\s*` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`).MatchString(code) {
		return true
	}
	paramRe := regexcache.MustCompile(
		`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)` +
			`|\([^)]*\b` + q + `\b[^)]*\)\s*=>`)
	if paramRe.MatchString(code) {
		return true
	}
	declRe := regexcache.MustCompile(`\b(?:var|let|const)\s+` + q + `\b`)
	for _, m := range declRe.FindAllStringIndex(code, -1) {
		if realAssign != nil {
			if loc := realAssign.FindStringIndex(code[m[0]:]); loc != nil && loc[0] == 0 {
				rest := strings.TrimSpace(code[m[0]+loc[1]:])
				if !strings.HasPrefix(rest, ".") {
					continue
				}
			}
		}
		return true
	}
	destRe := regexcache.MustCompile(
		`\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?` + q + `\s*(?:[,}=])[^}]*\}\s*=`)
	exactRe := regexcache.MustCompile(`^\{\s*` + q + `\s*[,}]`)
	globalRe := regexcache.MustCompile(`^(?:window|globalThis|self)\b`)
	for _, m := range destRe.FindAllStringIndex(code, -1) {
		rest := strings.TrimSpace(code[m[1]:])
		if exactRe.MatchString(code[m[0]:]) {
			if loc := globalRe.FindStringIndex(rest); loc != nil &&
				!strings.HasPrefix(strings.TrimSpace(rest[loc[1]:]), ".") {
				continue
			}
		}
		return true
	}
	return false
}

// importBindsName reports whether a static import binds
// name locally (default, namespace or named binding), so
// a bare use is the imported value, not the global.
// Importing under another name leaves the global live; a
// side-effect or dynamic import binds nothing. The
// module specifier is a literal placeholder in lexed
// code.
func importBindsName(code, name string) bool {
	clauseRe := regexcache.MustCompile(
		"\\bimport\\s+(?:type\\s+)?([^\\x01;]*?)\\s+from\\s*\\x01")
	for _, m := range clauseRe.FindAllStringSubmatch(code, -1) {
		clause := strings.TrimSpace(m[1])
		if i := strings.Index(clause, "{"); i >= 0 {
			head := strings.TrimSpace(
				strings.TrimSuffix(strings.TrimSpace(clause[:i]), ","))
			if head == name {
				return true
			}
			end := strings.LastIndex(clause, "}")
			if end < i {
				continue
			}
			for _, entry := range strings.Split(clause[i+1:end], ",") {
				fields := strings.Fields(entry)
				if len(fields) > 1 && fields[0] == "type" &&
					fields[1] != "as" {
					fields = fields[1:]
				}
				binding := ""
				if len(fields) == 1 {
					binding = fields[0]
				} else if len(fields) == 3 && fields[1] == "as" {
					binding = fields[2]
				}
				if binding == name {
					return true
				}
			}
			continue
		}
		fields := strings.Fields(clause)
		if len(fields) == 1 && fields[0] == name {
			return true
		}
		if len(fields) == 3 && fields[0] == "*" &&
			fields[1] == "as" && fields[2] == name {
			return true
		}
		if len(fields) > 0 && strings.TrimSuffix(fields[0], ",") == name {
			return true
		}
	}
	return false
}

// aliasUseValidAny reports whether a use at useStart can
// still hold the value bound at any of defEnds.
func aliasUseValidAny(code, alias string, defEnds []int, useStart int) bool {
	for _, defEnd := range defEnds {
		if aliasUseValid(code, alias, defEnd, useStart) {
			return true
		}
	}
	return false
}

// aliasUseValid reports whether an alias use at useStart
// can still hold the value bound at defEnd: the use must
// follow the definition and no reassignment of the alias
// may intervene.
func aliasUseValid(code, alias string, defEnd, useStart int) bool {
	if useStart < defEnd {
		return false
	}
	q := regexp.QuoteMeta(alias)
	reassignRe := regexcache.MustCompile(
		`\b` + q + `\s*(=|\+=|-=|\*=|/=|%=|\+\+|--)` +
			`|\+\+\s*` + q + `\b|--\s*` + q + `\b`)
	segment := code[defEnd:useStart]
	for _, m := range reassignRe.FindAllStringSubmatchIndex(segment, -1) {
		if m[0] > 0 && segment[m[0]-1] == '.' {
			continue // member assignment, not the local alias
		}
		if m[2] >= 0 && segment[m[2]:m[3]] == "=" && m[1] < len(segment) &&
			(segment[m[1]] == '=' || segment[m[1]] == '>') {
			continue // comparison or arrow parameter
		}
		return false
	}
	return true
}
