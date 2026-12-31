// Package webtransportguard inventories WebTransport shapes in recorded
// HTML/JS bodies: new WebTransport.
//
// Why it matters: WebTransport opens HTTP/3 datagram and stream channels to
// a server — a newer exfiltration and C2-shaped transport a
// reviewer should see beside fetch/XHR/WebSocket, gated
// behind secure contexts.
//
// Verdicts:
//   - webtransportguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - webtransportguard_connect (quiet): new WebTransport shape.
//   - webtransportguard_bidi_stream (quiet): createBidirectionalStream shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package webtransportguard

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
	VerdictInsecureContext = "webtransportguard_insecure_context"
	VerdictConnect         = "webtransportguard_connect"
	VerdictBidiStream      = "webtransportguard_bidi_stream"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webtransportguard signal. Shapes carries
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
	ids := detailSafe(strings.Join(e.Identities, ", "))
	shapes := detailSafe(strings.Join(e.Shapes, ", "))
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebTransport (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebTransport (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		detailSafe(e.Method), detailSafe(e.Template), shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories WebTransport shapes in served responses,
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

// ctorPatterns are construction shapes for WebTransport: a
// bare or global-qualified `new` (with or without
// parentheses) and Reflect.construct. Matches glued to an
// identifier or a dot are lookalikes (foo.WebTransport,
// WebTransport2), not the global constructor.
var ctorRe = regexp.MustCompile(`new\s*(?:\(\s*)*(` + globalQualifier + `)WebTransport`)
var reflectRe = regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*(` + globalQualifier + `)WebTransport`)
var (
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasUseRe = regexp.MustCompile(
		`(?:\bnew\s*(?:\(\s*)*|Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	compoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=)`)
	aliasRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*(` + globalQualifier +
		`)WebTransport\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	destructureRe = regexp.MustCompile(
		`\{([^{}]*)\}\s*=\s*(?:window|self|globalThis|top|parent)` +
			`(?:\s*\.\s*(?:window|self|globalThis|top|parent))*(\s*\.)?`)
	destructureEntryRe = regexp.MustCompile(
		`^\.?WebTransport\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=.*)?$`)
)

// bidiRe is the stream-opening method call on a transport
// object; a bare createBidirectionalStream() with no
// receiver is some other function and stays inert.
var bidiRe = regexp.MustCompile(`\.\s*createBidirectionalStream\s*\(`)

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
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
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet) {
			continue
		}
		code, literals := lexJS(rewrite20261229c(snippet))
		code = rewriteGlobalAliasChain29b(code)
		shadowed := shadowedGlobal(code)
		for _, re := range []*regexp.Regexp{ctorRe, reflectRe} {
			for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
					!(code[m[2]:m[3]] == "" && shadowed) {
					emit(VerdictConnect, "new WebTransport")
				}
			}
		}
		scanAliases(code, literals, shadowed, emit)
		for range bidiRe.FindAllStringIndex(code, -1) {
			emit(VerdictBidiStream, "createBidirectionalStream")
		}
		scanBidiAliases(code, emit)
	}
}

// globalQualifier is an optional, repeatable global-object
// qualifier; bracket access and optional chaining are
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|self|globalThis|top|parent)\s*\.\s*)*`

// snippetMayMatch is the keyword prefilter: every shape
// carries a webtransport/createbidirectionalstream
// fragment, a \u or \x escape spelling one (the lexer
// decodes both inside bracket-access strings), an
// identity escape or line continuation splitting one
// ('Web\Transport', 'WebTrans\<LF>port' — both decode
// to the plain name), or a literal concatenation that
// could assemble one, so large benign bodies skip the
// lexer entirely.
func snippetMayMatch(snippet string) bool {
	lower := strings.ToLower(snippet)
	for _, needle := range []string{
		"webtransport", "createbidirectionalstream", `\u`, `\x`,
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if strings.Contains(lower, `\`) {
		// Removing line continuations and then every
		// remaining backslash rejoins a keyword split
		// by an identity escape; a benign backslash
		// body still skips the lexer.
		joined := strings.NewReplacer(
			"\\\r\n", "", "\\\n", "", "\\\r", "", `\`, "",
		).Replace(lower)
		if strings.Contains(joined, "webtransport") ||
			strings.Contains(joined, "createbidirectionalstream") {
			return true
		}
	}
	return strings.Contains(snippet, "+") &&
		strings.ContainsAny(snippet, "'\"`")
}

// scanAliases tracks constructor aliases in source order:
// const WT = WebTransport, destructuring from the global
// object, and copies of tracked aliases. A use before the
// assignment, or after reassignment to an untracked value,
// does not count.
func scanAliases(code string, literals []string, shadowed bool,
	emit func(verdict, shape string)) {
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
				name := em[1]
				if name == "" {
					name = "WebTransport"
				}
				events = append(events, event{m[0], 0, name, "", false})
				continue
			}
			// Computed/quoted key: {'WebTransport': WT}
			if idx := placeholderIdxRe.FindStringSubmatchIndex(entry); idx != nil &&
				idx[0] == 0 {
				key := literalValue(literals, entry[idx[2]:idx[3]])
				rest := strings.TrimSpace(entry[idx[1]:])
				if strings.HasPrefix(rest, ":") && key == "WebTransport" {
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
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			name != "WebTransport" {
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
				emit(VerdictConnect, "new WebTransport")
			}
		case 3:
			delete(tracked, e.name)
		case 1:
			if m := aliasRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				(m[1] != "" || !shadowed) {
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

// shadowedGlobal reports whether the snippet declares a
// local binding named WebTransport (class/function/var/
// parameter/import/destructure from a non-global), so bare
// uses are the local, not the API. A binding taken from
// the global object itself is not a shadow. Snippet-wide
// and scope-blind by design: the FP-killer stance prefers
// quiet over guessing scopes.
func shadowedGlobal(code string) bool {
	const q = "WebTransport"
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
// Name2 and Name.member stay inert while a bare
// construction without parentheses still counts.
func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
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

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	// Browsers fold fullwidth and ideographic-dot
	// spellings before resolving the host.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		}
		return r
	}, host)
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
