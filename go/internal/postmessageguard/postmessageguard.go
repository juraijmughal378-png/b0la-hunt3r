// Package postmessageguard inventories postMessage
// shapes in recorded HTML/JS response bodies.
//
// Why it matters: window.postMessage is a cross-origin
// channel with no built-in authentication. A message
// listener that never checks event.origin will act on
// messages from any site that frames or opens the page —
// a classic route to DOM XSS and account actions. The
// mirror mistake is sending with targetOrigin '*', which
// delivers the payload (sometimes tokens or state) to
// whatever origin happens to hold the window reference.
// Both shapes are visible in the recorded body, so they
// can be inventoried without a browser.
//
// Verdicts:
//   - postmessageguard_listener_no_origin_check (loud):
//     a message listener with no origin-check pattern in
//     the same body.
//   - postmessageguard_wildcard_target (loud):
//     postMessage sent with '*' as targetOrigin.
//   - postmessageguard_listener_with_origin_check
//     (quiet): listener plus an origin-check pattern.
//   - postmessageguard_explicit_target (quiet):
//     postMessage sent to an explicit origin literal.
//
// Shape names are recorded; body excerpts and payloads
// are not. Signals, not findings: the origin check may
// live in another script, and '*' may carry only public
// data — a human confirms.
package postmessageguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictListenerNoOriginCheck   = "postmessageguard_listener_no_origin_check"
	VerdictWildcardTarget          = "postmessageguard_wildcard_target"
	VerdictListenerWithOriginCheck = "postmessageguard_listener_with_origin_check"
	VerdictExplicitTarget          = "postmessageguard_explicit_target"
	VerdictListenerJSONParse       = "postmessageguard_listener_json_parse_no_origin_check"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// These run over lexed code (see lexJS): comments are
// blanked, every string/template literal is replaced by
// a \x01<index>\x02 placeholder into the literal table,
// bracket member access and optional chaining are
// normalised to dot form, and unicode-escaped identifier
// characters are decoded, so code quoted in a comment or
// string is inert, a payload string cannot pose as an
// argument, and qualified/bracket/escape spellings of
// the real API still match. Listener registration counts
// only on the window (bare, window, self or globalThis):
// a worker/port/socket 'message' handler is not a window
// postMessage listener.
const (
	globalQualifier = `(?:(?:window|self|globalThis)\s*\.\s*)?`
	literalConcat   = `(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)`
)

var (
	listenerRe = regexp.MustCompile(globalQualifier +
		`addEventListener\s*\(\s*` + literalConcat)
	bracketListenerRe = regexp.MustCompile(
		`(?:window|self|globalThis)\s*\[\s*` + literalConcat +
			`\s*\]\s*\(\s*` + literalConcat)
	onmessageRe = regexp.MustCompile(globalQualifier +
		`onmessage\s*=(?:[^=>]|$)`)
	bracketOnmessageRe = regexp.MustCompile(
		`(?:window|self|globalThis)\s*\[\s*` + literalConcat +
			`\s*\]\s*=(?:[^=>]|$)`)
	jsonParseRe = regexp.MustCompile(globalQualifier +
		`JSON\s*\.\s*parse\s*\(`)
	postMessageRe        = regexp.MustCompile(`postMessage\s*\(`)
	bracketPostMessageRe = regexp.MustCompile(
		`\[\s*` + literalConcat + `\s*\]\s*\(`)
	allowlistRe = regexp.MustCompile(`allowedOrigins?|trustedOrigins?`)
	// Origin-check shapes: direct comparison (either
	// side), string-method check, allowlist membership,
	// switch dispatch, or a named allowlist/trusted
	// variable. The receiver is captured so a
	// location.origin comparison — not an event-origin
	// check — does not quiet a listener.
	originCompareRe  = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\.origin\s*(?:===|!==|==|!=)`)
	originReversedRe = regexp.MustCompile(`(?:===|!==|==|!=)\s*([A-Za-z_$][A-Za-z0-9_$]*)\.origin\b`)
	// Substring methods on event.origin (includes /
	// startsWith / endsWith / match) are NOT an origin
	// check (2026-12-29): an attacker origin can carry
	// the trusted string as a prefix, suffix or label.
	originMemberRe = regexp.MustCompile(`\.\s*(?:has|includes)\s*\([^()]*?([A-Za-z_$][A-Za-z0-9_$]*)\.origin\b`)
	originSwitchRe = regexp.MustCompile(`\bswitch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\.origin\s*\)`)
)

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
	switch e.Verdict {
	case VerdictListenerNoOriginCheck:
		return fmt.Sprintf("%s %s serves a postMessage listener (%s) with no origin check in the same body — any framing/opening origin may drive it; %d hit(s), identities %s, statuses %v — signal only: the check may live in another script; fix if confirmed: validate event.origin against an exact allowlist before acting on event.data",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictListenerJSONParse:
		return fmt.Sprintf("%s %s serves a postMessage listener that JSON.parse()s message data with no origin check in the same body (%s) — any origin can feed structured payloads into the handler; %d hit(s), identities %s, statuses %v — signal only: the check may live in another script; fix if confirmed: validate event.origin against an exact allowlist before parsing event.data",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWildcardTarget:
		return fmt.Sprintf("%s %s sends postMessage with targetOrigin '*' (%s) — payload goes to whatever origin holds the window; %d hit(s), identities %s, statuses %v — signal only: confirm the payload is public; fix if not: pass the exact recipient origin as targetOrigin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictListenerWithOriginCheck:
		return fmt.Sprintf("%s %s serves a postMessage listener with an origin-check pattern (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictExplicitTarget:
		return fmt.Sprintf("%s %s sends postMessage to an explicit origin (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s postMessage shape (%s) — verdict not judged from this entry; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories postMessage shapes in served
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
		key := strings.Join([]string{method, template, verdict, reviewOriginKey(ex.URL)}, "\x00")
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
		if id := normalizeLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[reviewScrubShape(shape)] = true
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
		template := templateOf(ex.URL)
		scan := scanBody(body)
		if scan.listener {
			if scan.originCheck {
				add(ex, template, VerdictListenerWithOriginCheck, false, "listener+origin-check")
			} else {
				add(ex, template, VerdictListenerNoOriginCheck, true, "listener")
				if scan.jsonParse {
					add(ex, template, VerdictListenerJSONParse, true, "listener+json-parse")
				}
			}
		}
		if scan.wildcard {
			add(ex, template, VerdictWildcardTarget, true, "wildcard-target")
		}
		for _, host := range scan.explicitHosts {
			add(ex, template, VerdictExplicitTarget, false, "explicit-target:"+host)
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

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// stripControlRune drops control characters and the
// unicode line/paragraph separators, which some
// renderers treat as line breaks.
func stripControlRune(r rune) rune {
	if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
		return -1
	}
	return r
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it, so
// padded spellings aggregate and a method cannot
// inject lines into a rendered detail.
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped
// and control characters cannot ride into a detail line.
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
		seg = strings.Map(stripControlRune, seg)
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

type bodyScan struct {
	listener      bool
	originCheck   bool
	jsonParse     bool
	wildcard      bool
	explicitHosts []string
}

// snippetKeywords is the keyword prefilter applied
// before lexing a snippet. It is safe because every
// verdict-producing shape spells at least one of these
// in the raw snippet: a listener carries 'message' (or
// the addEventListener/onmessage name when the event
// name is concatenated), a send carries postMessage (or
// 'message' when the name is concatenated in brackets),
// an origin check carries origin/allowed/trusted, a
// JSON.parse carries JSON, and every escape-spelled
// identifier or literal carries a \u escape.
var snippetKeywords = []string{
	"message", "Message", "postMessage", "onmessage",
	"addEventListener", "Listener", "origin", "Origin",
	"allowed", "trusted", "JSON", `\u`,
}

func snippetMayMatter(snippet string) bool {
	for _, keyword := range snippetKeywords {
		if strings.Contains(snippet, keyword) {
			return true
		}
	}
	return false
}

// scanBody lexes the body's executable snippets (see
// extractJS) and judges listener / origin-check / send
// shapes on code only.
func scanBody(body string) bodyScan {
	snippets, onmessageListener := extractJS(body)
	out := bodyScan{listener: onmessageListener}
	for _, snippet := range snippets {
		if !snippetMayMatter(snippet) {
			continue
		}
		code, literals := lexJS(snippet)
		code = normalizeIndirect20261230(code, literals)
		for _, m := range findAllIf(code, "addEventListener", listenerRe) {
			if !boundaryBefore(code, m[0]) || precededByNew(code, m[0]) {
				continue
			}
			if value, ok := literalConcatValue(code[m[2]:m[3]], literals); ok &&
				value == "message" {
				out.listener = true
			}
		}
		for _, m := range findAllIf(code, "[", bracketListenerRe) {
			if !boundaryBefore(code, m[0]) || precededByNew(code, m[0]) {
				continue
			}
			name, ok1 := literalConcatValue(code[m[2]:m[3]], literals)
			event, ok2 := literalConcatValue(code[m[4]:m[5]], literals)
			if ok1 && ok2 && name == "addEventListener" && event == "message" {
				out.listener = true
			}
		}
		for _, m := range findAllIndexIf(code, "onmessage", onmessageRe) {
			if boundaryBefore(code, m[0]) && !shadowDeclaration(code, m[0]) {
				out.listener = true
			}
		}
		for _, m := range findAllIf(code, "[", bracketOnmessageRe) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if value, ok := literalConcatValue(code[m[2]:m[3]], literals); ok &&
				value == "onmessage" {
				out.listener = true
			}
		}
		if hasOriginCheck(code) {
			out.originCheck = true
		}
		for _, m := range findAllIndexIf(code, "JSON", jsonParseRe) {
			if boundaryBefore(code, m[0]) {
				out.jsonParse = true
			}
		}
		// Sends: dot/bare postMessage and bracket-spelled
		// ['post' + 'Message'] calls. The bracket map is
		// built once per snippet so argument scanning can
		// jump matched brackets instead of rescanning
		// nested spans (deeply nested postMessage calls
		// stay linear).
		var match []int
		scanSend := func(open int) {
			if match == nil {
				match = bracketMatch(code)
			}
			value, ok := callTargetValue(code, open, match, literals)
			if !ok {
				return
			}
			switch {
			case value == "*":
				out.wildcard = true
			default:
				if host, ok := explicitTargetHost(value); ok {
					out.explicitHosts = append(out.explicitHosts, host)
				}
			}
		}
		for _, m := range findAllIndexIf(code, "postMessage", postMessageRe) {
			// Any receiver may hold a window (parent, win,
			// opener, contentWindow...), but a $-glued or
			// identifier-glued name is a different
			// function, and constructing postMessage
			// throws without sending.
			if m[0] > 0 && isIdentByte(code[m[0]-1]) {
				continue
			}
			if precededByNewChain(code, m[0]) {
				continue
			}
			scanSend(m[1] - 1)
		}
		for _, m := range findAllIf(code, "[", bracketPostMessageRe) {
			if value, ok := literalConcatValue(code[m[2]:m[3]], literals); ok &&
				value == "postMessage" {
				scanSend(m[1] - 1)
			}
		}
	}
	return out
}

// findAllIf runs re over code only when keyword is
// present: a cheap substring gate so a huge snippet
// without the API name does not pay a full regex scan
// per pattern.
func findAllIf(code, keyword string, re *regexp.Regexp) [][]int {
	if !strings.Contains(code, keyword) {
		return nil
	}
	return re.FindAllStringSubmatchIndex(code, -1)
}

func findAllIndexIf(code, keyword string, re *regexp.Regexp) [][]int {
	if !strings.Contains(code, keyword) {
		return nil
	}
	return re.FindAllStringIndex(code, -1)
}

// boundaryBefore reports whether a match at i is not
// glued to a preceding identifier character or dot, so
// lookalike identifiers ($addEventListener) and member
// expressions on other objects (worker.addEventListener,
// foo.window.addEventListener) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// precededByNew reports whether the match at i is the
// operand of a new expression, which throws for these
// APIs instead of registering or sending.
func precededByNew(code string, i int) bool {
	return precedingWord(code, i) == "new"
}

// precededByNewChain is precededByNew for a member
// expression: it walks back over the receiver chain
// (new win.postMessage) before looking for the keyword.
func precededByNewChain(code string, i int) bool {
	j := i
	for j > 0 && isCodeSpace(code[j-1]) {
		j--
	}
	if j == 0 || code[j-1] != '.' {
		return precedingWord(code, i) == "new"
	}
	for j > 0 {
		for j > 0 && isCodeSpace(code[j-1]) {
			j--
		}
		if j > 0 && code[j-1] == '.' {
			j--
			continue
		}
		start := j
		for j > 0 && isIdentByte(code[j-1]) {
			j--
		}
		if j == start {
			break
		}
		k := j
		for k > 0 && isCodeSpace(code[k-1]) {
			k--
		}
		if k > 0 && code[k-1] == '.' {
			j = k - 1
			continue
		}
		return precedingWord(code, j) == "new"
	}
	return precedingWord(code, j) == "new"
}

// shadowDeclaration reports whether a bare onmessage
// assignment at i is really a var/let/const declaration
// of a shadowing local, which registers no handler.
func shadowDeclaration(code string, i int) bool {
	switch precedingWord(code, i) {
	case "var", "let", "const":
		return true
	}
	return false
}

// precedingWord returns the identifier immediately
// before i, skipping whitespace.
func precedingWord(code string, i int) string {
	j := i
	for j > 0 && (code[j-1] == ' ' || code[j-1] == '\t' ||
		code[j-1] == '\n' || code[j-1] == '\r') {
		j--
	}
	end := j
	for j > 0 && isIdentByte(code[j-1]) {
		j--
	}
	return code[j:end]
}

// hasOriginCheck reports an origin-check pattern in
// lexed code. A comparison against location.origin (or
// another non-event origin) is not an event-origin check
// and does not count.
func hasOriginCheck(code string) bool {
	code = stripDeadCode20261230(code)
	if strings.Contains(code, ".origin") {
		for _, re := range []*regexp.Regexp{
			originCompareRe, originReversedRe,
			originMemberRe, originSwitchRe,
		} {
			// Iterate matches with early exit: a body
			// of nothing but origin comparisons must
			// not pay for every match up front.
			for pos := 0; pos < len(code); {
				m := re.FindStringSubmatchIndex(code[pos:])
				if m == nil {
					break
				}
				if isEventReceiver(code[pos+m[2] : pos+m[3]]) {
					return true
				}
				pos += m[1]
				if m[1] == 0 {
					pos++
				}
			}
		}
	}
	if !strings.Contains(code, "llowedOrigin") &&
		!strings.Contains(code, "rustedOrigin") {
		return false
	}
	for _, m := range allowlistRe.FindAllStringIndex(code, -1) {
		if m[0] == 0 || !isIdentByte(code[m[0]-1]) {
			if m[1] >= len(code) || !isIdentByte(code[m[1]]) {
				return true
			}
		}
	}
	return false
}

func isEventReceiver(name string) bool {
	switch name {
	case "location", "document", "window", "self", "globalThis", "navigator":
		return false
	}
	return true
}

// bracketMatch maps each opening bracket index to its
// matching closing index (or -1), in one stack pass.
func bracketMatch(code string) []int {
	match := make([]int, len(code))
	for i := range match {
		match[i] = -1
	}
	type open struct {
		char byte
		at   int
	}
	var stack []open
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			stack = append(stack, open{code[i], i})
		case ')', ']', '}':
			if len(stack) == 0 {
				continue
			}
			top := stack[len(stack)-1]
			if (top.char == '(' && code[i] == ')') ||
				(top.char == '[' && code[i] == ']') ||
				(top.char == '{' && code[i] == '}') {
				match[top.at] = i
				stack = stack[:len(stack)-1]
			}
		}
	}
	return match
}

// topLevelEnd scans code[start:end] for a top-level
// comma, jumping matched bracket pairs, and returns its
// index, or end when there is none. Only top-level
// characters are visited, so nested calls are not
// rescanned per enclosing call.
func topLevelComma(code string, start, end int, match []int) int {
	for i := start; i < end; {
		switch code[i] {
		case '(', '[', '{':
			if match[i] > i && match[i] < end {
				i = match[i] + 1
				continue
			}
			i++
		case ',':
			return i
		case ')', ']', '}':
			return end
		default:
			i++
		}
	}
	return end
}

// callTargetValue resolves the targetOrigin value of the
// postMessage call whose '(' is at code[open]: either a
// literal second argument or the top-level targetOrigin
// entry of an options-object second argument. Only a
// statically literal value resolves.
func callTargetValue(code string, open int, match []int, literals []string) (string, bool) {
	callEnd := len(code)
	if match[open] > open {
		callEnd = match[open]
	}
	firstComma := topLevelComma(code, open+1, callEnd, match)
	if firstComma >= callEnd {
		return "", false
	}
	secondStart := firstComma + 1
	secondEnd := topLevelComma(code, secondStart, callEnd, match)
	for secondStart < secondEnd && isCodeSpace(code[secondStart]) {
		secondStart++
	}
	for secondEnd > secondStart && isCodeSpace(code[secondEnd-1]) {
		secondEnd--
	}
	if secondStart >= secondEnd {
		return "", false
	}
	if code[secondStart] == '{' {
		return optionsTargetValue(code, secondStart, secondEnd, match, literals)
	}
	return literalConcatValue(code[secondStart:secondEnd], literals)
}

func isCodeSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
		c == '\f' || c == '\v'
}

// optionsTargetValue reads the top-level targetOrigin
// entry of the options object at code[start] ('{').
// Quoted, computed and dot-normalised keys count; a
// nested object's targetOrigin does not; duplicate keys
// resolve last-wins, as in JS.
func optionsTargetValue(code string, start, end int, match []int, literals []string) (string, bool) {
	inner := end
	if match[start] > start && match[start] < end {
		inner = match[start]
	}
	value := ""
	found := false
	i := start + 1
	for i < inner {
		for i < inner && (isCodeSpace(code[i]) || code[i] == ',') {
			i++
		}
		if i >= inner {
			break
		}
		key, next, ok := optionsKey(code, i, inner, match, literals)
		if !ok {
			// Unreadable entry (spread, getter, ...):
			// skip to its top-level comma.
			i = topLevelComma(code, i, inner, match) + 1
			continue
		}
		i = next
		for i < inner && isCodeSpace(code[i]) {
			i++
		}
		if i >= inner || code[i] != ':' {
			// Shorthand or method entry: no literal
			// value; a shorthand targetOrigin still
			// overwrites an earlier entry.
			if key == "targetOrigin" {
				value, found = "", false
			}
			i = topLevelComma(code, i, inner, match) + 1
			continue
		}
		i++
		entryEnd := topLevelComma(code, i, inner, match)
		if key == "targetOrigin" {
			value, found = literalConcatValue(code[i:entryEnd], literals)
		}
		i = entryEnd + 1
	}
	return value, found
}

// optionsKey reads one object-literal key at code[i]:
// an identifier, a quoted literal, a computed
// ['literal'] (already dot-normalised by the lexer when
// it is a plain identifier literal, so .name is the
// computed form), or a computed literal concatenation.
func optionsKey(code string, i, end int, match []int, literals []string) (string, int, bool) {
	switch {
	case code[i] == '\x01':
		j := i
		for j < end && code[j] != '\x02' {
			j++
		}
		if j >= end {
			return "", i, false
		}
		return literalValue(literals, code[i+1:j]), j + 1, true
	case code[i] == '[':
		close := match[i]
		if close <= i || close >= end {
			return "", i, false
		}
		value, ok := literalConcatValue(code[i+1:close], literals)
		return value, close + 1, ok
	case code[i] == '.' && i+1 < end && isIdentByte(code[i+1]):
		j := i + 1
		for j < end && isIdentByte(code[j]) {
			j++
		}
		return code[i+1 : j], j, true
	case isIdentByte(code[i]):
		j := i
		for j < end && isIdentByte(code[j]) {
			j++
		}
		return code[i:j], j, true
	}
	return "", i, false
}

// explicitTargetHost classifies a non-wildcard literal
// targetOrigin: '/' (and a whitespace-padded '*', which
// URL-parses as a relative path) is the same-origin
// target; an http(s) or protocol-relative origin yields
// its canonical host. Only the host is recorded —
// userinfo, port, path and query never are, a
// token-shaped subdomain label is redacted, and a
// wildcard host ('https://*', 'https://*.example.test')
// is not an explicit origin a browser would deliver to.
func explicitTargetHost(value string) (string, bool) {
	trimmed := strings.Trim(value, " \t\n\r\f\v")
	if trimmed == "/" || (trimmed == "*" && value != "*") {
		return "same-origin", true
	}
	rest := trimmed
	lower := asciiLower(rest)
	switch {
	case strings.HasPrefix(lower, "https:"):
		rest = rest[len("https:"):]
	case strings.HasPrefix(lower, "http:"):
		rest = rest[len("http:"):]
	case strings.HasPrefix(rest, "//"):
		// Protocol-relative: keep as-is for parsing.
	default:
		return "", false
	}
	rest = strings.TrimLeft(rest, `/\`)
	u, err := url.Parse("//" + rest)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	// Token check on the original-case labels:
	// canonicalHost lower-cases, and case mixing is
	// part of the token shape.
	for _, label := range strings.Split(u.Hostname(), ".") {
		if models.IsTokenPathSegment(label) {
			return "{redacted}", true
		}
	}
	host := canonicalHost(u.Hostname())
	if host == "" || strings.Contains(host, "*") {
		return "", false
	}
	return host, true
}

// canonicalHost lower-cases a host, folds a trailing
// dot, and canonicalises IP spellings — including
// inet_aton loopback forms (127.1, 0x7f000001,
// 2130706433, 0177.0.0.1) — so one host aggregates
// under one shape however it was spelled.
func canonicalHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIPv4(host); ok {
		return ip.String()
	}
	return host
}

// atonIPv4 parses inet_aton IPv4 spellings: 1-4
// dot-separated parts in decimal, octal (leading 0) or
// hex (0x), non-final parts single bytes, the final
// part filling the remaining bytes.
func atonIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		base := 10
		digits := part
		if strings.HasPrefix(digits, "0x") {
			base, digits = 16, digits[2:]
		} else if len(digits) > 1 && digits[0] == '0' {
			base = 8
		}
		if digits == "" {
			return nil, false
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil, false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return nil, false
		}
		values[i] = n
	}
	var addr uint32
	for i, n := range values {
		if i == len(values)-1 {
			addr |= uint32(n)
		} else {
			addr |= uint32(n) << (24 - 8*i)
		}
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)), true
}
