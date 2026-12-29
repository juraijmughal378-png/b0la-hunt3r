// Package serialguard inventories Web Serial shapes in recorded
// HTML/JS bodies: navigator.serial port access.
//
// Why it matters: Serial ports reach microcontrollers, modems and industrial
// kit; a page opening one can read or write raw device
// traffic, so the shape belongs on a reviewer's list and
// browsers gate it behind secure contexts.
//
// Verdicts:
//   - serialguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - serialguard_request_port (quiet): serial.requestPort shape.
//   - serialguard_get_ports (quiet): serial.getPorts shape.
//   - serialguard_writer (quiet): port.writer shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package serialguard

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
	VerdictInsecureContext = "serialguard_insecure_context"
	VerdictRequestPort     = "serialguard_request_port"
	VerdictGetPorts        = "serialguard_get_ports"
	VerdictWriter          = "serialguard_writer"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated serialguard signal. Shapes carries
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
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewDedupeShapes(e.Shapes), ", ")
	e.Statuses = reviewCleanStatuses(e.Statuses)
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web Serial (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	switch e.Verdict {
	case VerdictRequestPort, VerdictGetPorts, VerdictWriter:
	default:
		return fmt.Sprintf("%s %s inventoried (%s) — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web Serial (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web Serial shapes in served responses,
// loud first, then method, template and verdict.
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
			method := reviewMethod(ex.Method)
			key := strings.Join([]string{reviewOrigin(page), method, template, verdict}, "\x00")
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

// navigatorQualifier is navigator, optionally reached
// through (or as) a parenthesised global/navigator.
const navigatorQualifier = `(?:\(?(?:window|globalThis|self)\s*\)?\s*\.\s*)?\(?navigator\s*\)?`
const literalExpr = "(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)"

var placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert (wave 25).
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	// Cheap prefilter: every matchable shape carries a
	// needle (or a \u escape spelling one); bodies
	// without any cannot match, so skip the lex.
	lower := strings.ToLower(body)
	hit := false
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJSStringEvalE(snippet)
		scanCode(code, literals, emit)
	}
}

func literalName(literals []string, expr string) string {
	name := ""
	for _, p := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		name += literalValue(literals, p[1])
	}
	return name
}

// boundaryBefore: not glued to a preceding identifier
// character or dot, so lookalikes (foo.navigator,
// mynavigator) stay inert.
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

// parsePage: browsers percent-decode the host before
// resolving it; Go's parser rejects escapes there, so a
// host that only parses after decoding is decoded and
// re-parsed (decoded host must be plain host characters).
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
// control characters, so padded spellings aggregate
// together and a label cannot inject detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// isLoopbackHost: hosts browsers treat as secure
// contexts even over http: localhost/*.localhost
// (trailing dot included), any 127/8 or ::1 spelling,
// and inet_aton spellings (127.1, 0x7f000001,
// 2130706433) with browser bounds on each part.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(reviewFoldString(host)), ".")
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

var (
	serialDirectRe  = regexp.MustCompile(navigatorQualifier + `\s*\.\s*serial\s*\.\s*(requestPort|getPorts)\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	serialFeatureRe = regexp.MustCompile(literalExpr + `\s+in\s+` + navigatorQualifier + `(?:[^A-Za-z0-9_$]|$)`)
	serialMethFeat  = regexp.MustCompile(literalExpr + `\s+in\s+` + navigatorQualifier + `\s*\.\s*serial(?:[^A-Za-z0-9_$]|$)`)
	// A writer counts only on a receiver tracked from
	// requestPort/getPorts: a bare .writable.getWriter()
	// is the generic streams API on any WritableStream.
	serialChainedRe = regexp.MustCompile(
		`\(\s*await\s+` + navigatorQualifier +
			`\s*\.\s*serial\s*\.\s*(?:requestPort\s*\([^)]*\)\s*\)|getPorts\s*\(\s*\)\s*(?:\)\s*)?(?:\[[^\]]*\]|\.\s*at\s*\([^)]*\))\s*\)?)\s*\.\s*writable\s*\.\s*getWriter\s*\(`)
	serialChainedAliasRe = regexp.MustCompile(
		`\(\s*await\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*requestPort\s*\([^)]*\)\s*\)\s*\.\s*writable\s*\.\s*getWriter\s*\(`)
)

// Alias tracking is source-ordered (wave 16): a use
// before the assignment, or after the alias is
// reassigned to something else, does not count.
// Tracked kinds: the serial object itself
// (const s = navigator.serial, const {serial} =
// navigator), a port from requestPort/getPorts, and
// a port's writable stream. One pass with fixed
// patterns — no per-alias regex compilation, so a
// body full of aliases stays linear-ish.
var (
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	serialObjRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*` + navigatorQualifier +
			`\s*\.\s*serial\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	portRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(?:await\s*)?\(?\s*` + navigatorQualifier +
			`\s*\.\s*serial\s*\.\s*(?:requestPort\s*\(|getPorts\s*\(\s*\)\s*\)?\s*(?:\[[^\]]*\]|\.\s*at\s*\([^)]*\)))`)
	aliasPortRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(?:await\s*)?\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:requestPort\s*\(|getPorts\s*\(\s*\)\s*\)?\s*(?:\[[^\]]*\]|\.\s*at\s*\([^)]*\)))`)
	writableRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*writable\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	copyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	destructureSerialRe = regexp.MustCompile(
		`\{\s*([^{}]*)\}\s*=\s*(?:\(\s*)*` + navigatorQualifier +
			`\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	destructureSerialEntryRe = regexp.MustCompile(
		`^serial(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?$`)
	portDestructureRe = regexp.MustCompile(
		`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)[^\]]*\]\s*=\s*(?:await\s*)?\(?\s*` +
			navigatorQualifier + `\s*\.\s*serial\s*\.\s*getPorts\s*\(`)
	aliasMethodUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(requestPort|getPorts)\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	writerUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*writable\s*\.\s*getWriter\s*\(`)
	writableWriterUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*getWriter\s*\(`)
)

var scanNeedles = []string{"serial", "navigator", `\u`, "&#", "javascript", "srcdoc",
	"eval", "function", "settimeout", "setinterval", "import"}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	emitMethod := func(name string) {
		if name == "getPorts" {
			emit(VerdictGetPorts, "serial.getPorts")
		} else if name == "requestPort" {
			emit(VerdictRequestPort, "serial.requestPort")
		}
	}
	for _, m := range serialDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range serialFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == "serial" {
			emit(VerdictRequestPort, "navigator.serial")
		}
	}
	for _, m := range serialMethFeat.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitMethod(literalName(literals, code[m[2]:m[3]]))
		}
	}
	for _, m := range serialChainedRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emit(VerdictWriter, "port.writer")
		}
	}
	scanAliases(code, emit, emitMethod)
}

const (
	kindSerial = iota + 1
	kindPort
	kindWritable
)

func scanAliases(code string, emit func(verdict, shape string), emitMethod func(string)) {
	type event struct {
		at     int
		assign bool
		name   string
		rhs    string
		logic  bool
		kind   int // forced kind (destructuring)
		method string
	}
	var events []event
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) {
			continue
		}
		events = append(events, event{
			at: m[0], assign: true, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: m[4] >= 0,
		})
	}
	for _, m := range destructureSerialRe.FindAllStringSubmatchIndex(code, -1) {
		if !destructureBoundary(code, m[0]) {
			continue
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			em := destructureSerialEntryRe.FindStringSubmatch(strings.TrimSpace(entry))
			if em == nil {
				continue
			}
			name := em[1]
			if name == "" {
				name = "serial"
			}
			events = append(events, event{
				at: m[0], assign: true, name: name, kind: kindSerial,
			})
		}
	}
	for _, m := range portDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if destructureBoundary(code, m[0]) {
			events = append(events, event{
				at: m[0], assign: true, name: code[m[2]:m[3]], kind: kindPort,
			})
		}
	}
	for _, m := range aliasMethodUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]], method: code[m[4]:m[5]],
			})
		}
	}
	for _, m := range writerUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]], kind: kindPort,
			})
		}
	}
	for _, m := range writableWriterUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]], kind: kindWritable,
			})
		}
	}
	for _, m := range serialChainedAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]], kind: kindSerial,
			})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]int{}
	for _, e := range events {
		if !e.assign {
			switch {
			case e.method != "":
				if tracked[e.name] == kindSerial {
					emitMethod(e.method)
				}
			case e.kind == kindPort:
				if tracked[e.name] == kindPort {
					emit(VerdictWriter, "port.writer")
				}
			case e.kind == kindWritable:
				if tracked[e.name] == kindWritable {
					emit(VerdictWriter, "port.writer")
				}
			case e.kind == kindSerial: // chained alias writer
				if tracked[e.name] == kindSerial {
					emit(VerdictWriter, "port.writer")
				}
			}
			continue
		}
		if e.kind != 0 {
			tracked[e.name] = e.kind
			continue
		}
		kind := 0
		switch {
		case serialObjRHSRe.MatchString(e.rhs):
			kind = kindSerial
		case portRHSRe.MatchString(e.rhs):
			kind = kindPort
		default:
			if m := aliasPortRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				tracked[m[1]] == kindSerial {
				kind = kindPort
			} else if m := writableRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				tracked[m[1]] == kindPort {
				kind = kindWritable
			} else if m := copyRHSRe.FindStringSubmatch(e.rhs); m != nil {
				kind = tracked[m[1]]
			}
		}
		if kind != 0 {
			tracked[e.name] = kind
		} else if !e.logic {
			delete(tracked, e.name)
		}
	}
}

// isCompareOrArrow reports whether the = ending at i
// is really ==, === or =>, not an assignment.
func isCompareOrArrow(code string, i int) bool {
	return i < len(code) && (code[i] == '=' || code[i] == '>')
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
