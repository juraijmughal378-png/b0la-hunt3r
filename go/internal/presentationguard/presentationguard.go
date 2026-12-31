// Package presentationguard inventories Presentation API shapes in recorded
// HTML/JS bodies: PresentationRequest.
//
// Why it matters: Casting to a second screen can move sensitive content onto
// a shared display and probes the local network for
// receivers; inventoried so a reviewer confirms the receiver
// URLs are the product's own.
//
// Verdicts:
//   - presentationguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - presentationguard_request (quiet): new PresentationRequest shape.
//   - presentationguard_default_request (quiet): presentation.defaultRequest shape.
//   - presentationguard_http_receiver (loud): literal receiver URL
//     over plain http to a non-loopback host — cast content
//     crosses the network unencrypted.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package presentationguard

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
	VerdictInsecureContext = "presentationguard_insecure_context"
	VerdictRequest         = "presentationguard_request"
	VerdictDefaultRequest  = "presentationguard_default_request"
	VerdictHTTPReceiver    = "presentationguard_http_receiver"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated presentationguard signal. Shapes carries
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
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses Presentation API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPReceiver:
		return fmt.Sprintf("%s %s casts via Presentation API (%s) to a receiver over plain http — cast content crosses the network unencrypted; signal only: a human confirms the receiver is the product's own; fix if confirmed: serve the receiver over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictRequest, VerdictDefaultRequest:
		return fmt.Sprintf("%s %s uses Presentation API (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s Presentation API shape (%s) — verdict not judged from this entry; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Presentation API shapes in served responses,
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

var (
	ctorRe    = regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `PresentationRequest`)
	reflectRe = regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `PresentationRequest`)
	// defaultRe is navigator.presentation.defaultRequest;
	// a trailing identifier character or dot (defaultRequest2,
	// defaultRequest.foo read of a sub-property is still the
	// default request, so only identifier glue is excluded
	// by boundaryAfterIdent below).
	defaultRe = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*presentation\s*\.\s*defaultRequest`)
	presAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + globalQualifier +
			`navigator\s*\.\s*presentation\b`)
	presDestructureRe = regexp.MustCompile(
		`\{\s*presentation(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\}\s*=\s*` +
			globalQualifier + `navigator\b`)
	// literalConcatRe matches one string-literal argument or
	// a +-concatenation of literals, as lexJS placeholders.
	literalConcatRe = regexp.MustCompile("\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*")
	placeholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
)

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict string, loud bool, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, loud, shape)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJSStringEvalE(snippet)
		for _, re := range []*regexp.Regexp{ctorRe, reflectRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
					continue
				}
				emit(VerdictRequest, false, "new PresentationRequest")
				if httpReceiverArg(code, m[1], literals) {
					emit(VerdictHTTPReceiver, true, "PresentationRequest:http-receiver")
				}
			}
		}
		for _, m := range defaultRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfterIdent(code, m[1]) {
				emit(VerdictDefaultRequest, false, "presentation.defaultRequest")
			}
		}
		tracked := map[string]bool{}
		for _, m := range presAssignRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			if boundaryBefore(code, m[0]) {
				tracked[code[m[2]:m[3]]] = true
			}
		}
		for _, m := range presDestructureRe.FindAllStringSubmatch(code, -1) {
			name := m[1]
			if name == "" {
				name = "presentation"
			}
			tracked[name] = true
		}
		for name := range tracked {
			aliasRe := regexcache.MustCompile(regexp.QuoteMeta(name) +
				`\s*\.\s*defaultRequest`)
			for _, m := range aliasRe.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfterIdent(code, m[1]) {
					emit(VerdictDefaultRequest, false, "presentation.defaultRequest")
				}
			}
		}
	}
}

// boundaryAfterIdent reports whether a match ending at i
// is not glued to a following identifier character, so
// defaultRequest2 stays inert while a following dot
// (defaultRequest.start) still counts.
func boundaryAfterIdent(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c < 0x80
}

// httpReceiverArg reports whether the constructor argument
// list starting at or after i carries a literal receiver
// URL over plain http to a non-loopback host. Only literal
// first-argument shapes are judged: a bare literal, an
// array of literals (any element), and +-concatenations
// of literals. A literal prefix that already proves the
// http scheme but not the host (http:// + hostVar) is
// loud; a proven loopback host is not.
func httpReceiverArg(code string, i int, literals []string) bool {
	rest := strings.TrimLeft(code[i:], " \t\n\r\f\v")
	// A parenthesised constructor, new (PresentationRequest)
	// ([urls]), closes its parens before the argument list.
	for strings.HasPrefix(rest, ")") {
		rest = strings.TrimLeft(rest[1:], " \t\n\r\f\v")
	}
	if strings.HasPrefix(rest, ",") {
		// Reflect.construct(PresentationRequest, [urls])
		// puts the receiver list in the second argument.
		rest = strings.TrimLeft(rest[1:], " \t\n\r\f\v")
	} else if strings.HasPrefix(rest, "(") {
		rest = strings.TrimLeft(rest[1:], " \t\n\r\f\v")
	} else {
		return false
	}
	// A spread argument list, (...[urls]) or (...['url']),
	// carries the same literal receivers one level in.
	rest = strings.TrimPrefix(rest, "...")
	rest = strings.TrimLeft(rest, " \t\n\r\f\v")
	// An array of receivers, or Reflect.construct's
	// arguments list wrapping that array one level deeper.
	isArray := false
	for strings.HasPrefix(rest, "[") {
		isArray = true
		rest = strings.TrimLeft(rest[1:], " \t\n\r\f\v")
	}
	for {
		// An element may itself be a spread, [...['url']].
		rest = strings.TrimLeft(rest, "[. \t\n\r\f\v")
		m := literalConcatRe.FindStringIndex(rest)
		if m == nil || m[0] != 0 {
			return false
		}
		value := ""
		for _, p := range placeholderRe.FindAllStringSubmatch(rest[m[0]:m[1]], -1) {
			value += literalValue(literals, p[1])
		}
		tail := strings.TrimLeft(rest[m[1]:], " \t\n\r\f\v")
		partial := strings.HasPrefix(tail, "+")
		if isHTTPReceiver(value, partial) {
			return true
		}
		if !isArray {
			return false
		}
		if !strings.HasPrefix(tail, ",") {
			return false
		}
		rest = strings.TrimLeft(tail[1:], " \t\n\r\f\v")
		if strings.HasPrefix(rest, "]") {
			return false
		}
	}
}

// isHTTPReceiver judges one literal receiver value the way
// a browser URL parser would: leading C0/space trimmed,
// tab/newline removed anywhere, scheme case-insensitive.
// partial means more of the value follows in a variable,
// so an http:// prefix with no host yet still counts,
// while a host already proven loopback does not.
func isHTTPReceiver(value string, partial bool) bool {
	v := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	v = strings.TrimLeft(v, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	lower := strings.ToLower(v)
	if !strings.HasPrefix(lower, "http:") {
		return false
	}
	rest := v[len("http:"):]
	rest = strings.TrimPrefix(rest, "//")
	host := rest
	if end := strings.IndexAny(host, "/?#"); end >= 0 {
		host = host[:end]
	}
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	if host == "" {
		// http: with no host yet: loud only when the
		// rest is still coming (partial) or the literal
		// is exactly a scheme-relative stub; a bare
		// "http:" literal resolves against the page and
		// proves nothing.
		return partial && strings.HasPrefix(lower, "http://")
	}
	if partial && !strings.ContainsAny(rest, "/?#") && !strings.Contains(host, ".") &&
		!strings.Contains(host, ":") {
		// Host may still grow (http://local + hostVar);
		// only a complete-looking loopback name is
		// proven, anything else keeps the loud signal.
		if isLoopbackHost(host) {
			return false
		}
		return true
	}
	return !isLoopbackHost(host)
}

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self.); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?`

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

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	return reviewMethod(method)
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
