// Package nfcguard inventories Web NFC shapes in recorded
// HTML/JS bodies: NDEFReader scan/write.
//
// Why it matters: NFC reads and writes physical tags — payment-adjacent,
// access badges, smart posters; a page scanning or writing
// tags is touching the physical world and browsers gate it
// behind secure contexts.
//
// Verdicts:
//   - nfcguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - nfcguard_reader (quiet): new NDEFReader shape.
//   - nfcguard_scan (quiet): ndef.scan shape.
//   - nfcguard_write (quiet): ndef.write shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package nfcguard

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
	VerdictInsecureContext = "nfcguard_insecure_context"
	VerdictReader          = "nfcguard_reader"
	VerdictScan            = "nfcguard_scan"
	VerdictWrite           = "nfcguard_write"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated nfcguard signal. Shapes carries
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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web NFC (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web NFC (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web NFC shapes in served responses,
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

// ctorPatterns are construction shapes for the listed
// constructors: a bare or global-qualified `new` (with
// or without parentheses) and Reflect.construct.
// Matches glued to an identifier or a dot on either
// side are lookalikes, not the global constructor.
var ctorPatterns = []struct {
	re      *regexp.Regexp
	verdict string
	shape   string
}{
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `NDEFReader`), VerdictReader, "new NDEFReader"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `NDEFReader`), VerdictReader, "new NDEFReader"},
}

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape / HTML entity
// spelling one, or a global qualifier for a bracket-
// concatenated name); bodies without any cannot match,
// so skip the lex entirely.
var scanNeedles = []string{
	"ndef", "window", "globalthis", "self", `\u`, "&#",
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

// Receiver and constructor-alias tracking, processed in
// source order: scan/write count only on a receiver
// with NFC evidence at that point — a variable (or
// property path) assigned a new NDEFReader earlier in
// the snippet and not since reassigned, a copy of one,
// an ndef-named receiver, or a directly chained
// construction. A generic .scan()/.write() (barcode
// scanner, stream, undefined.write) is not Web NFC.
var (
	nfcPath      = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*`
	nfcAssignRe  = regexp.MustCompile(`(` + nfcPath + `)\s*(\?\?|\|\||&&)?=`)
	nfcMethodRe  = regexp.MustCompile(`(` + nfcPath + `)\s*\.\s*(scan|write)\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	nfcCtorUseRe = regexp.MustCompile(`(?:new\s*(?:\(\s*)*` + globalQualifier + `|Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `)([A-Za-z_$][A-Za-z0-9_$]*)`)
	nfcChainRe   = regexp.MustCompile(`^\s*(?:\)\s*)*(?:\([^()]*\)\s*)?(?:\)\s*)*\.\s*(scan|write)\s*\(`)
	nfcNewRHSRe  = regexp.MustCompile(`^\s*(?:\(\s*)*new\s*(?:\(\s*)*` + globalQualifier + `([A-Za-z_$][A-Za-z0-9_$]*)`)
	nfcCtorRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*` + globalQualifier + `NDEFReader\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	nfcCopyRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*(` + nfcPath + `)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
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
		code, literals := lexJSStringEval29(snippet)
		code = normalize20261229b(code, literals)
		for _, p := range ctorPatterns {
			for _, m := range p.re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
					emit(p.verdict, p.shape)
				}
			}
		}
		scanTracked(code, emit)
	}
}

func scanTracked(code string, emit func(verdict, shape string)) {
	emitMethod := func(method string) {
		if method == "scan" {
			emit(VerdictScan, "ndef.scan")
		} else {
			emit(VerdictWrite, "ndef.write")
		}
	}
	type event struct {
		at     int
		kind   int // 0 assign, 1 method call, 2 ctor use
		path   string
		rhs    string
		rest   string
		logic  bool
		method string
	}
	var events []event
	for _, m := range nfcAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) {
			continue
		}
		events = append(events, event{
			at: m[0], kind: 0, path: normalizePath(code[m[2]:m[3]]),
			rhs: code[m[1]:], logic: m[4] >= 0,
		})
	}
	for _, m := range nfcMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		events = append(events, event{
			at: m[0], kind: 1, path: normalizePath(code[m[2]:m[3]]),
			method: code[m[4]:m[5]],
		})
	}
	for _, m := range nfcCtorUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
			continue
		}
		events = append(events, event{
			at: m[0], kind: 2, path: code[m[2]:m[3]],
			rest: code[m[1]:],
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].kind < events[j].kind
	})
	receivers := map[string]bool{}
	ctorAliases := map[string]bool{}
	for _, e := range events {
		switch e.kind {
		case 1:
			if receivers[e.path] || isNDEFNamed(e.path) {
				emitMethod(e.method)
			}
		case 2:
			if e.path != "NDEFReader" && !ctorAliases[e.path] {
				continue
			}
			if e.path != "NDEFReader" {
				emit(VerdictReader, "new NDEFReader")
			}
			if m := nfcChainRe.FindStringSubmatch(e.rest); m != nil {
				emitMethod(m[1])
			}
		case 0:
			if m := nfcNewRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				(m[1] == "NDEFReader" || ctorAliases[m[1]]) {
				receivers[e.path] = true
				continue
			}
			if nfcCtorRHSRe.MatchString(e.rhs) &&
				!strings.Contains(e.path, ".") {
				ctorAliases[e.path] = true
				continue
			}
			if m := nfcCopyRHSRe.FindStringSubmatch(e.rhs); m != nil {
				src := normalizePath(m[1])
				if receivers[src] {
					receivers[e.path] = true
					continue
				}
				if ctorAliases[src] && !strings.Contains(e.path, ".") {
					ctorAliases[e.path] = true
					continue
				}
			}
			if !e.logic {
				delete(receivers, e.path)
				delete(ctorAliases, e.path)
			}
		}
	}
}

// isNDEFNamed reports whether the receiver's last path
// segment carries ndef as a name part (ndef, ndefReader,
// myNdef, tag_ndef) — not merely as letters inside
// another word (undefined, indefinitely).
func isNDEFNamed(path string) bool {
	seg := path
	if i := strings.LastIndex(path, "."); i >= 0 {
		seg = path[i+1:]
	}
	if seg == "NDEFReader" {
		return false
	}
	lower := strings.ToLower(seg)
	if lower == "ndef" || strings.Contains(seg, "Ndef") ||
		strings.Contains(seg, "NDEF") {
		return true
	}
	if strings.HasPrefix(lower, "ndef") && len(seg) > 4 {
		c := seg[4]
		return c == '_' || c == '$' ||
			c >= '0' && c <= '9' || c >= 'A' && c <= 'Z'
	}
	return strings.HasSuffix(lower, "_ndef")
}

func normalizePath(path string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, path)
}

// isCompareOrArrow reports whether the = ending at i
// is really ==, === or =>, not an assignment.
func isCompareOrArrow(code string, i int) bool {
	return i < len(code) && (code[i] == '=' || code[i] == '>')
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
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
