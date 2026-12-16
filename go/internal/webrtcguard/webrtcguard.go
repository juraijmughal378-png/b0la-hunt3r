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
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictTURNCredentials:
		return fmt.Sprintf("%s %s embeds TURN relay credentials in client script (%s) — every visitor owns them and relay bandwidth can be abused at the owner's expense; signal only: they may be short-lived and scoped; fix if confirmed: issue ephemeral TURN credentials per session from the server; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCleartextSignaling:
		return fmt.Sprintf("%s %s uses a cleartext signalling URL (%s) — session setup and ICE candidates are exposed and rewritable in transit; signal only: it may be a local/dev endpoint; fix if confirmed: signal over https/wss; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSTUNServer:
		return fmt.Sprintf("%s %s configures a STUN server (%s) — the operator sees connection metadata; inventoried beside the TURN shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictTURNServer:
		return fmt.Sprintf("%s %s configures a TURN relay (%s) with no credential field beside it in the same script window; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s constructs an RTCPeerConnection (%s) — WebRTC surface inventoried beside its ICE/signalling shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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

const globalObject = `(?:window|self|globalThis|top|parent)`

func memberOf(name string) string {
	return `(?:\s*(?:\?\.|\.)\s*` + name +
		`|\s*(?:\?\.)?\s*\[\s*["']` + name + `["']\s*\])`
}

var (
	peerConnectionRe = regexp.MustCompile(
		`\bnew\s+(?:` + globalObject + memberOf("RTCPeerConnection") +
			`|\b(?:webkit)?RTCPeerConnection)\s*\(`)
	iceServerRe = regexp.MustCompile(
		`(?i)^(stun|turns|turn):(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)(?::([0-9]+))?`)
)

// maxCredentialWindow bounds the script context inspected
// before a cleartext URL for a signalling name.
const maxCredentialWindow = 256

// scan inventories one body. add records one hit.
// RTCPeerConnection construction is read from code; ICE and
// cleartext-signalling shapes are read from string literal
// values (decoded, concatenations joined), where a browser
// would take them from.
func scan(rawBody string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	body := codeView(rawBody)
	for _, m := range peerConnectionRe.FindAllStringIndex(body, -1) {
		if precededByMember(body, m[0]) {
			continue
		}
		add(VerdictPeerConnection, false, "rtc:peer-connection")
	}
	spans := objectSpans(body)
	for _, lit := range stringLiterals(body) {
		value := strings.TrimSpace(lit.value)
		if m := iceServerRe.FindStringSubmatch(value); m != nil &&
			validICEHost(m[2], m[3]) {
			kind := strings.ToLower(m[1])
			host := strings.Trim(m[2], "[]")
			if kind == "stun" {
				shape := "stun:cross-origin"
				if canonicalHost(host) == canonicalHost(page.Hostname()) {
					shape = "stun:same-origin"
				}
				add(VerdictSTUNServer, false, shape)
			} else if turnCredential(body, spans, lit.start) {
				add(VerdictTURNCredentials, true, kind+":with-credentials")
			} else {
				add(VerdictTURNServer, false, kind+":no-credentials")
			}
			continue
		}
		lower := strings.ToLower(value)
		for _, scheme := range []string{"http", "ws"} {
			if !strings.HasPrefix(lower, scheme+"://") {
				continue
			}
			rest := lower[len(scheme)+3:]
			if signalingShaped(rest) || signalingContext(body, lit.start) {
				add(VerdictCleartextSignaling, true, "signaling:"+scheme+"-url")
			}
		}
	}
}

// validICEHost reports whether an ICE host capture is a
// host shape rather than prose: a bracketed IPv6 literal, a
// dotted name with non-empty labels, or a single label with
// a port (turn:relay:3478).
func validICEHost(host, port string) bool {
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

type literalAt struct {
	value string
	start int
}

// stringLiterals returns every string literal value in the
// body with its start offset. Literal concatenations are
// joined; a literal glued to a dynamic part yields its
// known prefix value.
func stringLiterals(body string) []literalAt {
	var out []literalAt
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\'' && c != '"' && c != '`' {
			continue
		}
		if value, end, ok := parseLiteralConcat(body, i); ok {
			out = append(out, literalAt{value, i})
			i = end - 1
			continue
		}
		if value, end, ok := parseJSString(body, i); ok {
			out = append(out, literalAt{value, i})
			i = end - 1
		}
	}
	return out
}

type objectSpan struct{ start, end int }

// objectSpans returns every {...} span in the body,
// string-aware.
func objectSpans(body string) []objectSpan {
	var spans []objectSpan
	var stack []int
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\'', '"', '`':
			if _, end, ok := parseJSString(body, i); ok {
				i = end - 1
			}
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
// dynamic value.
func turnCredential(body string, spans []objectSpan, pos int) bool {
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
	inner := body[best.start+1 : best.end]
	credential := false
	for _, entry := range splitTopLevel(inner) {
		key, rest, ok := entryKey(strings.TrimSpace(entry))
		if !ok || key != "credential" {
			continue
		}
		value, end, ok := parseLiteralConcat(rest, 0)
		if !ok {
			credential = strings.TrimSpace(rest) != ""
			continue
		}
		if strings.TrimSpace(rest[end:]) != "" {
			credential = true
			continue
		}
		credential = value != "" && value != "include" &&
			value != "omit" && value != "same-origin"
	}
	return credential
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
	if i < len(entry) && (entry[i] == '\'' || entry[i] == '"' ||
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

var signalingSegments = map[string]bool{
	"signal": true, "signaling": true, "signalling": true,
	"socket": true, "websocket": true, "rtc": true,
	"peer": true, "peerconnection": true,
}

// signalingShaped reports whether the URL remainder
// (host/path, classification only) looks like a signalling
// endpoint: a whole host-label or path segment is a
// signalling word, so heartc/peerless/socketry do not flag.
func signalingShaped(rest string) bool {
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
