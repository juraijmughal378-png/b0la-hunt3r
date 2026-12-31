// Package webrtcguard inventories WebRTC shapes in
// recorded HTML/JS bodies: RTCPeerConnection use,
// iceServers STUN/TURN entries, TURN credentials
// embedded in client script, and cleartext (http/ws)
// signalling URLs.
//
// Why it matters: a TURN credential shipped in
// JavaScript is a credential every visitor owns — TURN
// relays are bandwidth, and stolen relay credentials
// are abused to proxy traffic at the owner's expense.
// Cleartext signalling exposes the session setup (SDP,
// ICE candidates with local addresses) to the network
// and lets an attacker rewrite it. STUN servers and
// peer connections themselves are normal WebRTC
// plumbing, inventoried quietly so the surface — and
// which third parties see connection metadata — is
// visible.
//
// Verdicts:
//   - webrtcguard_turn_credentials (loud): a turn:/turns:
//     entry with a credential field beside it in the
//     same script window.
//   - webrtcguard_cleartext_signaling (loud): an http://
//     or ws:// URL whose path or nearby context is
//     signalling-shaped.
//   - webrtcguard_stun_server (quiet): a stun: entry,
//     recorded as same/cross-origin by host category.
//   - webrtcguard_turn_server (quiet): a turn:/turns:
//     entry with no credential field beside it.
//   - webrtcguard_peer_connection (quiet):
//     RTCPeerConnection construction.
//
// Shape categories only: server hosts, usernames,
// credential values and signalling URLs are never
// recorded. Signals, not findings: TURN credentials may
// be short-lived and scoped by design, and the
// credential field beside a TURN entry may belong to a
// neighbouring object — a human confirms.
package webrtcguard

import (
	"fmt"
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
	VerdictTURNCredentials    = "webrtcguard_turn_credentials"
	VerdictCleartextSignaling = "webrtcguard_cleartext_signaling"
	VerdictSTUNServer         = "webrtcguard_stun_server"
	VerdictTURNServer         = "webrtcguard_turn_server"
	VerdictPeerConnection     = "webrtcguard_peer_connection"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webrtcguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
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
	ids := detailSafe(strings.Join(e.Identities, ", "))
	shapes := detailSafe(strings.Join(e.Shapes, ", "))
	switch e.Verdict {
	case VerdictTURNCredentials:
		return fmt.Sprintf("%s %s embeds TURN relay credentials in client script (%s) — every visitor owns them and relay bandwidth can be abused at the owner's expense; signal only: they may be short-lived and scoped; fix if confirmed: issue ephemeral TURN credentials per session from the server; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	case VerdictCleartextSignaling:
		return fmt.Sprintf("%s %s uses a cleartext signalling URL (%s) — session setup and ICE candidates are exposed and rewritable in transit; signal only: it may be a local/dev endpoint; fix if confirmed: signal over https/wss; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	case VerdictSTUNServer:
		return fmt.Sprintf("%s %s configures a STUN server (%s) — the operator sees connection metadata; inventoried beside the TURN shapes; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	case VerdictTURNServer:
		return fmt.Sprintf("%s %s configures a TURN relay (%s) with no credential field beside it in the same script window; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s constructs an RTCPeerConnection (%s) — WebRTC surface inventoried beside its ICE/signalling shapes; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories WebRTC shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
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

// globalQualifier is an optional, repeatable global-object
// qualifier; bracket access and optional chaining are
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|self|globalThis|top|parent)\s*\.\s*)*`

const ctorName = `((?:webkit|moz)?RTCPeerConnection)`

var (
	newCtorRe = regexp.MustCompile(
		`\bnew\s*(?:\(\s*)*(` + globalQualifier + `)` + ctorName)
	reflectCtorRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*(` +
			globalQualifier + `)` + ctorName)
	callCtorRe = regexp.MustCompile(
		`(` + globalQualifier + `)` + ctorName +
			`\s*\.\s*(?:call|apply)\s*\(`)
	iceServerRe = regexp.MustCompile(
		`(?i)^(stun|turns|turn):(\[[0-9a-fA-F:]+(?:%25[^\]]+)?\]|[A-Za-z0-9.\-_%]+)(?::([0-9]+))?`)
	iceUserinfoRe = regexp.MustCompile(
		`(?i)^(stun|turns|turn):([^/@\s:]*)(?::([^/@\s]*))?@(\[[0-9a-fA-F:]+(?:%25[^\]]+)?\]|[A-Za-z0-9.\-_%]+)(?::([0-9]+))?`)
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasUseRe = regexp.MustCompile(
		`(?:\bnew\s*(?:\(\s*)*|Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasCallUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:call|apply)\s*\(`)
	compoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=)`)
	aliasRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*(` + globalQualifier +
		`)((?:webkit|moz)?RTCPeerConnection)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	destructureRe = regexp.MustCompile(
		`\{([^{}]*)\}\s*=\s*(?:window|self|globalThis|top|parent)` +
			`(?:\s*\.\s*(?:window|self|globalThis|top|parent))*(\s*\.)?`)
	destructureEntryRe = regexp.MustCompile(
		`^\.?((?:webkit|moz)?RTCPeerConnection)\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=.*)?$`)
)

// maxCredentialWindow bounds the script context inspected
// before a cleartext URL for a signalling name.
const maxCredentialWindow = 256

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet) {
			continue
		}
		code, literals := lexJS(rewrite20261229c(snippet))
		scanCode(rewriteGlobalAliasChain29b(code), literals, page, add)
	}
}

// snippetMayMatch is the keyword prefilter: every shape
// carries an rtc/turn/stun/http/ws fragment, a \u or \x
// escape spelling one, or a literal concatenation that
// could assemble one, so large benign bodies skip the
// lexer entirely.
func snippetMayMatch(snippet string) bool {
	lower := strings.ToLower(snippet)
	for _, needle := range []string{
		"rtc", "turn", "stun", "http", "ws:", "//", `\u`, `\x`,
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return strings.Contains(snippet, "+") &&
		strings.ContainsAny(snippet, "'\"`")
}

func scanCode(code string, literals []string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	shadowed := map[string]bool{}
	for _, name := range []string{
		"RTCPeerConnection", "webkitRTCPeerConnection",
		"mozRTCPeerConnection",
	} {
		shadowed[name] = shadowedGlobal(code, name)
	}
	emitCtor := func(qual, name string) {
		if qual == "" && shadowed[name] {
			return
		}
		add(VerdictPeerConnection, false, "rtc:peer-connection")
	}
	for _, re := range []*regexp.Regexp{newCtorRe, reflectCtorRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
				emitCtor(code[m[2]:m[3]], code[m[4]:m[5]])
			}
		}
	}
	// .call/.apply matches end at the call paren, so only
	// the leading boundary is checked.
	for _, m := range callCtorRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitCtor(code[m[2]:m[3]], code[m[4]:m[5]])
		}
	}
	scanAliases(code, literals, shadowed, add)
	scanLiterals(code, literals, page, add)
}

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

// boundaryAfter reports whether a match ending at i is not
// glued to a following identifier character or dot, so
// Name2 and Name.member stay inert. For .call/.apply the
// match already ends at the call paren.
func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// scanAliases tracks constructor aliases in source order:
// const PC = RTCPeerConnection, destructuring from the
// global object, and copies of tracked aliases. A use
// before the assignment, or after reassignment to an
// untracked value, does not count.
func scanAliases(code string, literals []string,
	shadowed map[string]bool,
	add func(verdict string, loud bool, shape string)) {
	type event struct {
		at    int
		kind  int // 0 define, 1 assign, 2 use, 3 invalidate
		name  string
		rhs   string
		logic bool
	}
	var events []event
	var destructureSpans [][2]int
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		if m[4] >= 0 {
			continue // = window.foo: a member, not the global
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			entry = strings.TrimSpace(entry)
			if em := destructureEntryRe.FindStringSubmatch(entry); em != nil {
				name := em[2]
				if name == "" {
					name = em[1]
				}
				events = append(events, event{m[0], 0, name, "", false})
				continue
			}
			// Computed/quoted key: {'RTCPeerConnection': PC}
			if idx := placeholderIdxRe.FindStringSubmatchIndex(entry); idx != nil &&
				idx[0] == 0 {
				key := literalValue(literals, entry[idx[2]:idx[3]])
				rest := strings.TrimSpace(entry[idx[1]:])
				if strings.HasPrefix(rest, ":") &&
					(key == "RTCPeerConnection" ||
						key == "webkitRTCPeerConnection" ||
						key == "mozRTCPeerConnection") {
					name := strings.TrimSpace(rest[1:])
					if identRe.MatchString(name) {
						events = append(events,
							event{m[0], 0, name, "", false})
					}
				}
			}
		}
	}
	inDestructure := func(at int) bool {
		for _, span := range destructureSpans {
			if at >= span[0] && at < span[1] {
				return true
			}
		}
		return false
	}
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || inDestructure(m[0]) ||
			(m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>')) {
			continue
		}
		events = append(events, event{
			m[0], 1, code[m[2]:m[3]], code[m[1]:], m[4] >= 0,
		})
	}
	for _, m := range compoundRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && !inDestructure(m[0]) {
			events = append(events, event{m[0], 3, code[m[2]:m[3]], "", false})
		}
	}
	isCtor := func(name string) bool {
		return name == "RTCPeerConnection" ||
			name == "webkitRTCPeerConnection" ||
			name == "mozRTCPeerConnection"
	}
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			!isCtor(name) {
			events = append(events, event{m[0], 2, name, "", false})
		}
	}
	for _, m := range aliasCallUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if boundaryBefore(code, m[0]) && !isCtor(name) {
			events = append(events, event{m[0], 2, name, "", false})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].kind < events[j].kind
	})
	tracked := map[string]bool{}
	for _, e := range events {
		switch e.kind {
		case 0:
			tracked[e.name] = true
		case 2:
			if tracked[e.name] {
				add(VerdictPeerConnection, false, "rtc:peer-connection")
			}
		case 3:
			delete(tracked, e.name)
		case 1:
			if m := aliasRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				(m[1] != "" || !shadowed[m[2]]) {
				tracked[e.name] = true
				continue
			}
			if m := aliasCopyRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				tracked[m[1]] {
				tracked[e.name] = true
				continue
			}
			if !e.logic {
				delete(tracked, e.name)
			}
		}
	}
}

// scanLiterals inventories ICE and cleartext-signalling
// shapes from string literal values (decoded,
// concatenations joined; a literal glued to a dynamic
// part yields its known prefix), where a browser would
// take them from.
func scanLiterals(code string, literals []string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	spans := objectSpans(code)
	for _, occ := range literalOccurrences(code, literals) {
		value := cleanLiteralValue(occ.value)
		if m := iceUserinfoRe.FindStringSubmatch(value); m != nil &&
			validICEHost(m[4], m[5]) {
			kind := strings.ToLower(m[1])
			switch {
			case kind == "stun":
				host := strings.Trim(m[4], "[]")
				if decoded, err := url.PathUnescape(host); err == nil {
					host = decoded
				}
				shape := "stun:cross-origin"
				if canonicalHost(host) == canonicalHost(page.Hostname()) {
					shape = "stun:same-origin"
				}
				add(VerdictSTUNServer, false, shape)
			case m[3] != "":
				// turn:user:pass@host embeds the credential
				// in the URL itself; the value never leaks.
				add(VerdictTURNCredentials, true, kind+":with-credentials")
			default:
				// A username alone is not the relay secret.
				add(VerdictTURNServer, false, kind+":no-credentials")
			}
			continue
		}
		if m := iceServerRe.FindStringSubmatch(value); m != nil &&
			validICEHost(m[2], m[3]) {
			kind := strings.ToLower(m[1])
			host := strings.Trim(m[2], "[]")
			if decoded, err := url.PathUnescape(host); err == nil {
				host = decoded
			}
			if kind == "stun" {
				shape := "stun:cross-origin"
				if canonicalHost(host) == canonicalHost(page.Hostname()) {
					shape = "stun:same-origin"
				}
				add(VerdictSTUNServer, false, shape)
			} else if turnCredential(code, spans, literals, occ.start) {
				add(VerdictTURNCredentials, true, kind+":with-credentials")
			} else {
				add(VerdictTURNServer, false, kind+":no-credentials")
			}
			continue
		}
		lower := strings.ReplaceAll(strings.ToLower(value), `\`, "/")
		// A scheme-relative signalling URL inherits the
		// page scheme: cleartext only on an http page.
		if strings.HasPrefix(lower, "//") &&
			strings.EqualFold(page.Scheme, "http") {
			rest := lower[2:]
			if !isLoopbackCanonical(authorityHost(rest)) {
				decoded := rest
				if d, err := url.PathUnescape(rest); err == nil {
					decoded = d
				}
				if signalingShaped(decoded) ||
					signalingContext(code, occ.start) {
					add(VerdictCleartextSignaling, true,
						"signaling:scheme-relative-url")
				}
			}
			continue
		}
		for _, scheme := range []string{"http", "ws"} {
			if !strings.HasPrefix(lower, scheme+"://") {
				continue
			}
			rest := lower[len(scheme)+3:]
			if isLoopbackCanonical(authorityHost(rest)) {
				continue // local dev signalling is not loud
			}
			decoded := rest
			if d, err := url.PathUnescape(rest); err == nil {
				decoded = d
			}
			if signalingShaped(decoded) || signalingContext(code, occ.start) {
				add(VerdictCleartextSignaling, true, "signaling:"+scheme+"-url")
			}
		}
	}
}

// cleanLiteralValue folds a literal the way URL parsing
// does: tab/LF/CR removed anywhere, leading/trailing C0
// controls and space trimmed.
func cleanLiteralValue(value string) string {
	value = wsStripReplacer.Replace(value)
	return strings.TrimFunc(value, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	})
}

// authorityHost extracts the host from a URL remainder
// (authority/path): userinfo and port stripped, so
// 127.0.0.1@evil.example.test is judged by its real host.
func authorityHost(rest string) string {
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if strings.HasPrefix(authority, "[") {
		if end := strings.Index(authority, "]"); end >= 0 {
			return authority[:end+1]
		}
		return authority
	}
	if i := strings.Index(authority, ":"); i >= 0 {
		authority = authority[:i]
	}
	return authority
}

type literalOccurrence struct {
	value string
	start int
}

// literalOccurrences returns each literal or literal
// concatenation in lexed code once, with its start offset.
// Unterminated literals (marked \x00 by the lexer) are
// not values a browser uses and are skipped.
func literalOccurrences(code string, literals []string) []literalOccurrence {
	matches := placeholderIdxRe.FindAllStringSubmatchIndex(code, -1)
	var out []literalOccurrence
	for i := 0; i < len(matches); i++ {
		m := matches[i]
		value := literalValue(literals, code[m[2]:m[3]])
		end := m[1]
		for i+1 < len(matches) {
			next := matches[i+1]
			if strings.TrimSpace(code[end:next[0]]) != "+" {
				break
			}
			value += literalValue(literals, code[next[2]:next[3]])
			end = next[1]
			i++
		}
		if strings.Contains(value, "\x00") {
			continue
		}
		out = append(out, literalOccurrence{value, m[0]})
	}
	return out
}

// validICEHost reports whether an ICE host capture is a
// host shape rather than prose: a bracketed IPv6 literal, a
// dotted name with non-empty labels, or a single label with
// a port (turn:relay:3478).
func validICEHost(host, port string) bool {
	if port != "" {
		n := 0
		for _, r := range port {
			n = n*10 + int(r-'0')
			if n > 65535 {
				return false
			}
		}
		if n == 0 {
			return false
		}
	}
	if strings.HasPrefix(host, "[") {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if !strings.Contains(host, ".") {
		return port != "" && host != ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

type objectSpan struct{ start, end int }

// objectSpans returns every {...} span in lexed code
// (literals are placeholders, so braces in strings and
// regexes cannot skew the nesting).
func objectSpans(code string) []objectSpan {
	var spans []objectSpan
	var stack []int
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '{':
			stack = append(stack, i)
		case '}':
			if len(stack) > 0 {
				start := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				spans = append(spans, objectSpan{start, i})
			}
		}
	}
	return spans
}

// turnCredential reports whether the object enclosing the
// TURN literal at pos carries an effective credential: a
// top-level entry whose key is exactly "credential" (the
// RTCIceServer member; plural/capitalised keys are ignored
// by browsers), last duplicate wins, with a non-empty
// literal value that is not a fetch credentials mode, or a
// dynamic value that is not a falsy literal.
func turnCredential(code string, spans []objectSpan,
	literals []string, pos int) bool {
	best := objectSpan{-1, -1}
	for _, span := range spans {
		if span.start < pos && pos < span.end &&
			(best.start < 0 || span.end-span.start < best.end-best.start) {
			best = span
		}
	}
	if best.start < 0 {
		return false
	}
	inner := code[best.start+1 : best.end]
	return objectCredential(inner, literals)
}

// objectCredential reads the effective credential entry of
// one object body, following spread object literals and
// getters in source order (last wins). A spread identifier
// is unknown and leaves the verdict unchanged.
func objectCredential(inner string, literals []string) bool {
	credential := false
	for _, entry := range splitTopLevel(inner) {
		entry = strings.TrimSpace(entry)
		if entry == "credential" {
			// Shorthand {credential} is credential: credential.
			credential = true
			continue
		}
		if strings.HasPrefix(entry, "...") {
			spread := strings.TrimSpace(entry[3:])
			if strings.HasPrefix(spread, "{") &&
				strings.HasSuffix(spread, "}") {
				credential = objectCredential(
					spread[1:len(spread)-1], literals)
			}
			continue
		}
		if expr, ok := getterCredentialReturn(entry, literals); ok {
			// get credential() { return <expr>; } in any
			// key spelling; no return is an empty value
			// and still overrides an earlier entry.
			credential = credentialValue(expr, literals)
			continue
		}
		key, rest, ok := entryKey(entry, literals)
		if !ok || key != "credential" {
			continue
		}
		credential = credentialValue(rest, literals)
	}
	return credential
}

// getterCredentialReturn reads a credential getter entry
// in any key spelling — bare (get credential(){...}),
// quoted (get 'credential'(){...}) or computed
// (get ['credential'](){...}, normalised to
// get .credential(){...} by the lexer) — and returns its
// return expression, or "" when it has no return. Only
// the exact key counts: get credentialx(){...} is a
// different member. ok is false for any other entry.
func getterCredentialReturn(entry string, literals []string) (string, bool) {
	rest, ok := strings.CutPrefix(entry, "get")
	if !ok || rest == "" ||
		(rest[0] != ' ' && rest[0] != '\t' &&
			rest[0] != '\n' && rest[0] != '\r') {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	var key string
	if idx := placeholderIdxRe.FindStringSubmatchIndex(rest); idx != nil &&
		idx[0] == 0 {
		key = literalValue(literals, rest[idx[2]:idx[3]])
		rest = rest[idx[1]:]
	} else {
		rest = strings.TrimPrefix(rest, ".")
		i := 0
		for i < len(rest) && isIdentByte(rest[i]) {
			i++
		}
		if i == 0 {
			return "", false
		}
		key, rest = rest[:i], rest[i:]
	}
	if key != "credential" ||
		!strings.HasPrefix(strings.TrimSpace(rest), "(") {
		return "", false
	}
	if i := strings.Index(rest, "return"); i >= 0 {
		expr := strings.TrimSpace(rest[i+len("return"):])
		expr = strings.TrimSuffix(expr, "}")
		expr = strings.TrimSuffix(strings.TrimSpace(expr), ";")
		return expr, true
	}
	return "", true
}

func credentialValue(rest string, literals []string) bool {
	rest = strings.TrimSpace(rest)
	for strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") &&
		len(rest) > 1 {
		rest = strings.TrimSpace(rest[1 : len(rest)-1])
	}
	if rest == "" {
		return false
	}
	// A || / ?? chain composed only of known empty or
	// falsy literals ('' || '', null ?? '', '' ?? 'x')
	// evaluates to an empty credential, not a secret.
	if credentialExprState(rest, literals) == credentialEmpty {
		return false
	}
	if idx := placeholderIdxRe.FindStringSubmatchIndex(rest); idx != nil &&
		idx[0] == 0 {
		value := literalValue(literals, rest[idx[2]:idx[3]])
		end := idx[1]
		for {
			tail := strings.TrimSpace(rest[end:])
			if strings.HasPrefix(tail, "&&") {
				// 'secret' && '' evaluates to ''.
				rhs := strings.TrimSpace(tail[2:])
				if idx := placeholderIdxRe.FindStringSubmatchIndex(rhs); idx != nil &&
					idx[0] == 0 && idx[1] == len(rhs) &&
					literalValue(literals, rhs[idx[2]:idx[3]]) == "" {
					return false
				}
				switch rhs {
				case "undefined", "null", "false", "0", "NaN",
					"void 0", "void(0)", "!1", "''", `""`, "``":
					return false
				}
				return value != "" &&
					!strings.Contains(value, "\x00")
			}
			if !strings.HasPrefix(tail, "+") {
				if tail == "" {
					return value != "" && value != "include" &&
						value != "omit" && value != "same-origin" &&
						!strings.Contains(value, "\x00")
				}
				return true // glued to a dynamic part
			}
			tail = strings.TrimSpace(tail[1:])
			next := placeholderIdxRe.FindStringSubmatchIndex(tail)
			if next == nil || next[0] != 0 {
				return true
			}
			value += literalValue(literals, tail[next[2]:next[3]])
			end = len(rest) - len(tail) + next[1]
		}
	}
	switch rest {
	case "undefined", "null", "false", "0", "NaN", "void 0",
		"void(0)", "!1", "0.0", "''", `""`, "``":
		return false
	}
	return true
}

// Credential expression states for the || / ?? chain
// evaluation in credentialValue.
const (
	credentialUnknown = iota
	credentialEmpty
	credentialNonEmpty
)

// credentialExprState evaluates a || / ?? chain of
// literal operands: known-empty only when every path
// through the chain yields an empty/falsy literal
// (” || ”, null ?? ”), known-non-empty when the
// deciding operand is a non-empty literal, and unknown
// otherwise (a dynamic operand may carry a secret).
func credentialExprState(expr string, literals []string) int {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") &&
		len(expr) > 1 {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	if cond, then, els, ok := splitTernary(expr); ok {
		if truthy, known := constantTruthy(cond, literals); known {
			if truthy {
				return credentialExprState(then, literals)
			}
			return credentialExprState(els, literals)
		}
		if credentialExprState(then, literals) == credentialEmpty &&
			credentialExprState(els, literals) == credentialEmpty {
			return credentialEmpty
		}
		return credentialUnknown
	}
	if left, op, right, ok := splitLogical(expr); ok {
		state, nullish := credentialOperandState(left, literals)
		switch {
		case state == credentialNonEmpty:
			return credentialNonEmpty
		case op == "??" && state == credentialEmpty && !nullish:
			return credentialEmpty // '' ?? 'x' keeps ''
		case state == credentialEmpty:
			return credentialExprState(right, literals)
		default:
			return credentialUnknown
		}
	}
	state, _ := credentialOperandState(expr, literals)
	return state
}

// splitTernary splits cond ? then : else at the top
// level, skipping ?? and ?. and counting nested
// ternaries in the then branch.
func splitTernary(expr string) (string, string, string, bool) {
	depth, q := 0, -1
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?':
			if depth != 0 || i+1 < len(expr) &&
				(expr[i+1] == '?' || expr[i+1] == '.') {
				if i+1 < len(expr) && expr[i+1] == '?' {
					i++
				}
				continue
			}
			q = i
		}
		if q >= 0 {
			break
		}
	}
	if q < 0 {
		return "", "", "", false
	}
	depth, nested := 0, 0
	for i := q + 1; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?':
			if depth == 0 && i+1 < len(expr) &&
				expr[i+1] != '?' && expr[i+1] != '.' {
				nested++
			} else if i+1 < len(expr) && expr[i+1] == '?' {
				i++
			}
		case ':':
			if depth == 0 {
				if nested == 0 {
					return expr[:q], expr[q+1 : i], expr[i+1:], true
				}
				nested--
			}
		}
	}
	return "", "", "", false
}

// constantTruthy judges a ternary condition that is a
// known literal: keyword/number/string truthiness, with
// leading ! inverted. Anything else is unknown.
func constantTruthy(cond string, literals []string) (bool, bool) {
	cond = strings.TrimSpace(cond)
	for strings.HasPrefix(cond, "(") && strings.HasSuffix(cond, ")") &&
		len(cond) > 1 {
		cond = strings.TrimSpace(cond[1 : len(cond)-1])
	}
	if strings.HasPrefix(cond, "!") && !strings.HasPrefix(cond, "!=") {
		truthy, known := constantTruthy(cond[1:], literals)
		return !truthy, known
	}
	switch cond {
	case "true":
		return true, true
	case "false", "null", "undefined", "NaN", "void 0", "void(0)":
		return false, true
	}
	if state, _ := credentialOperandState(cond, literals); state != credentialUnknown {
		// A literal operand: non-empty string truthy,
		// empty/falsy literal falsy (0 included).
		return state == credentialNonEmpty, true
	}
	if n, err := strconv.ParseFloat(cond, 64); err == nil {
		return n != 0, true
	}
	return false, false
}

// credentialOperandState classifies one operand: a
// literal (or literal concatenation), a falsy/nullish
// keyword literal, or unknown. Fetch credentials modes
// count as empty, matching credentialValue.
func credentialOperandState(expr string, literals []string) (int, bool) {
	expr = strings.TrimSpace(expr)
	switch expr {
	case "undefined", "null", "void 0", "void(0)":
		return credentialEmpty, true
	case "false", "0", "0.0", "NaN", "!1":
		return credentialEmpty, false
	}
	value := ""
	for _, part := range strings.Split(expr, "+") {
		part = strings.TrimSpace(part)
		idx := placeholderIdxRe.FindStringSubmatchIndex(part)
		if idx == nil || idx[0] != 0 || idx[1] != len(part) {
			return credentialUnknown, false
		}
		value += literalValue(literals, part[idx[2]:idx[3]])
	}
	if value == "" || value == "include" || value == "omit" ||
		value == "same-origin" || strings.Contains(value, "\x00") {
		return credentialEmpty, false
	}
	return credentialNonEmpty, false
}

// splitLogical splits expr at its first top-level ||
// or ?? operator (mixing the two unparenthesised is a
// syntax error, so one operator kind decides).
func splitLogical(expr string) (string, string, string, bool) {
	depth := 0
	for i := 0; i+1 < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth == 0 && expr[i] == expr[i+1] &&
				(expr[i] == '|' || expr[i] == '?') &&
				(i+2 >= len(expr) || expr[i+2] != '=') {
				return expr[:i], expr[i : i+2], expr[i+2:], true
			}
		}
	}
	return "", "", "", false
}

// splitTopLevel splits an object body on commas that are
// not inside nested braces/brackets/parens. Literals are
// placeholders, so no comma hides inside a string.
func splitTopLevel(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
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

// entryKey reads an object entry's key (identifier, quoted
// placeholder, or computed ['credential'] normalised to
// .credential by the lexer) and returns the value text
// after the colon.
func entryKey(entry string, literals []string) (string, string, bool) {
	entry = strings.TrimPrefix(entry, ".")
	i := 0
	var key string
	if idx := placeholderIdxRe.FindStringSubmatchIndex(entry); idx != nil &&
		idx[0] == 0 {
		key = literalValue(literals, entry[idx[2]:idx[3]])
		i = idx[1]
	} else {
		for i < len(entry) && isIdentByte(entry[i]) {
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

var signalingSegments = map[string]bool{
	"signal": true, "signaling": true, "signalling": true,
	"signalr": true, "socket": true, "websocket": true,
	"ws": true, "rtc": true, "webrtc": true,
	"peer": true, "peerconnection": true,
}

// signalingShaped reports whether the URL remainder
// (host/path, classification only) looks like a signalling
// endpoint: a whole host-label or path segment is a
// signalling word, so heartc/peerless/socketry do not flag.
func signalingShaped(rest string) bool {
	// Only authority (minus userinfo) and path name the
	// endpoint; a signalling word in the query, fragment
	// or userinfo is not the endpoint's shape.
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	authority, path := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	rest = authority + path
	for _, segment := range strings.FieldsFunc(rest, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if signalingSegments[segment] {
			return true
		}
	}
	return false
}

// signalingContext reports whether the script just before a
// cleartext URL names it as signalling, by whole identifier
// segments (signalingEndpoint, websocketUrl), within the
// current statement.
func signalingContext(body string, at int) bool {
	start := at - maxCredentialWindow
	if start < 0 {
		start = 0
	}
	context := body[start:at]
	if i := strings.LastIndexAny(context, ";,{}"); i >= 0 {
		context = context[i+1:]
	}
	for _, ident := range strings.FieldsFunc(context, func(r rune) bool {
		return !(r == '$' || r == '_' ||
			r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9')
	}) {
		for _, segment := range camelSegments(ident) {
			if signalingSegments[segment] {
				return true
			}
		}
	}
	return false
}

// camelSegments splits an identifier into lower-cased
// segments on _/$ and lower-to-upper transitions.
func camelSegments(ident string) []string {
	var out []string
	start := 0
	for i := 1; i < len(ident); i++ {
		prev, c := ident[i-1], ident[i]
		if c == '_' || c == '$' ||
			(prev >= 'a' && prev <= 'z' && c >= 'A' && c <= 'Z') {
			out = append(out, strings.ToLower(
				strings.Trim(ident[start:i], "_$")))
			start = i
		}
	}
	out = append(out, strings.ToLower(strings.Trim(ident[start:], "_$")))
	return out
}

// shadowedGlobal reports whether the snippet declares a
// local binding with the global's name (class/function/
// var/parameter/import/destructure from a non-global), so
// bare uses of the name are the local, not the API. A
// binding taken from the global object itself
// (const X = window.X, const {X} = window) is not a
// shadow. Snippet-wide and scope-blind by design: the
// FP-killer stance prefers quiet over guessing scopes.
func shadowedGlobal(code, name string) bool {
	q := regexp.QuoteMeta(name)
	decls := []string{
		`\b(?:class|function)\s*\*?\s*` + q + `\b`,
		`\bimport\s+(?:\{\s*` + q + `\s*(?:,|\})|` + q + `\b)`,
		`\bimport\s+\{[^}]*\bas\s+` + q + `\b`,
		`\bimport\s+\*\s+as\s+` + q + `\b`,
		`\b(?:const|let|var)\s*\[[^\]]*\b` + q + `\b`,
		`\bcatch\s*\(\s*` + q + `\b`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
		`\b(?:const|let|var)\s+` + q + `\s*(?:;|,|$)`,
	}
	for _, pat := range decls {
		if regexcache.MustCompile(pat).MatchString(code) {
			return true
		}
	}
	assignRe := regexcache.MustCompile(`\b(?:const|let|var)\s+` + q + `\s*=`)
	selfRe := regexcache.MustCompile(
		`^\s*(?:\(\s*)*(?:window|globalThis|self|top|parent)` +
			`(?:\s*\.\s*(?:window|globalThis|self|top|parent))*\s*\.\s*` + q + `\b`)
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if !selfRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	destructureShadowRe := regexcache.MustCompile(
		`\{[^{}]*\b` + q + `\s*(?:=[^,}]*)?(?:,|\})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)(\s*\.)?`)
	for _, m := range destructureShadowRe.FindAllStringSubmatch(code, -1) {
		if m[2] != "" {
			return true
		}
		switch m[1] {
		case "window", "globalThis", "self", "top", "parent":
		default:
			return true
		}
	}
	return false
}

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines into a
// rendered detail: control/format characters drop,
// every unicode space folds to one ASCII space.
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
// whitespace/control/format character inside it, so
// padded spellings aggregate together.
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

// detailSafe strips control/format characters from a
// rendered field so it cannot inject extra lines.
func detailSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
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
