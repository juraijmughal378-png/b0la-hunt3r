// Package vibrateguard inventories Vibration shapes in recorded
// HTML/JS bodies: navigator.vibrate.
//
// Why it matters: Vibration is abused by scareware pages to simulate system
// alerts; inventoried beside notification shapes.
//
// Verdicts:
//   - vibrateguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - vibrateguard_vibrate (quiet): navigator.vibrate shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package vibrateguard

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
	VerdictInsecureContext = "vibrateguard_insecure_context"
	VerdictVibrate         = "vibrateguard_vibrate"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated vibrateguard signal. Shapes carries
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
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Vibration (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict != VerdictVibrate {
		return fmt.Sprintf("%s %s Vibration verdict unjudged (%s) — signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Vibration (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Vibration shapes in served responses,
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

// vibrateRe matches a call on the global navigator
// (bare or window/globalThis/self-qualified, including
// .call/.apply invocation). A member lookalike such as
// foo.navigator stays inert via the boundary check, and
// a bare reference without a call is not a use.
var vibrateRe = regexp.MustCompile(
	`(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*vibrate\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)

// bracketStringRe spots string-key member access, which
// can spell navigator/vibrate split across concatenated
// literals (['v'+'ibrate']) with no keyword fragment for
// the prefilter to see.
var bracketStringRe = regexp.MustCompile("\\[\\s*['\"`]")

var (
	// navigatorDeclRe finds a local binding of the name
	// navigator (declaration, parameter, import), which
	// shadows the global for bare spellings.
	navigatorDeclRe = regexp.MustCompile(
		`\b(?:const|let|var|class|function)\s+navigator\b|\bfunction\s*[A-Za-z_$]*\s*\([^)]*\bnavigator\b|\bnavigator\s*=>|\([^)]*\bnavigator\b[^)]*\)\s*=>|\bcatch\s*\(\s*navigator\b|\bimport\s+navigator\b|\bimport\s*\{[^}]*\bnavigator\s*[,}]|\b(?:const|let|var)\s*[\[{][^\]}]*\bnavigator\s*[,=\]}]`)
	navigatorFromGlobalRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+navigator\s*=\s*(?:window|globalThis|self)\s*\.\s*navigator\b|\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?\s*,\s*)*navigator\s*(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	aliasBindRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:(window|globalThis|self)\s*\.\s*)?navigator\s*(?:\.\s*vibrate)?\s*(?:;|,|$)`)
	destructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?\s*,\s*)*vibrate(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?(?:\s*=[^,{}]*)?(?:\s*,[^{}]*)?\}\s*=\s*(?:(window|globalThis|self)\s*\.\s*)?navigator\b`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func() {
		if insecure {
			add(VerdictInsecureContext, true, "navigator.vibrate")
		} else {
			add(VerdictVibrate, false, "navigator.vibrate")
		}
	}
	for _, snippet := range extractJS(body) {
		// Keyword prefilter: no fragment, no lexing.
		lower := strings.ToLower(snippet)
		if !strings.Contains(lower, "vib") &&
			!strings.Contains(lower, "navigator") &&
			!strings.Contains(lower, "eval") &&
			!strings.Contains(lower, "function") &&
			!strings.Contains(lower, "settimeout") &&
			!strings.Contains(lower, "setinterval") &&
			!strings.Contains(lower, "import") &&
			!strings.Contains(snippet, `\u`) &&
			!bracketStringRe.MatchString(snippet) {
			continue
		}
		code, _ := lexJSStringEvalE(snippet)
		code = review28bFrameQualifiers(code)
		shadowed := navigatorDeclRe.MatchString(code) &&
			!navigatorFromGlobalRe.MatchString(code)
		qualShadowed := shadowedQualifiers(code)
		// receiverOK: a bare navigator must not be
		// shadowed, and a qualifier must be the global.
		receiverOK := func(qualifier string) bool {
			if qualifier == "" {
				return !shadowed
			}
			return !qualShadowed[qualifier]
		}
		for _, m := range vibrateRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			qualifier := ""
			if m[2] >= 0 {
				qualifier = code[m[2]:m[3]]
			}
			if receiverOK(qualifier) {
				emit()
			}
		}
		// Aliases: const n = navigator; n.vibrate() and
		// const v = navigator.vibrate; v(), order- and
		// reassignment-checked.
		for _, m := range aliasBindRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			qualifier := ""
			if m[4] >= 0 {
				qualifier = code[m[4]:m[5]]
			}
			if name == "navigator" || !receiverOK(qualifier) {
				continue
			}
			fnAlias := strings.Contains(code[m[0]:m[1]], "vibrate")
			useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*\.\s*vibrate\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
			if fnAlias {
				useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
					`\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
			}
			for _, u := range useRe.FindAllStringIndex(code, -1) {
				if u[0] < m[1] || reassignedBetween(code, name, m[1], u[0]) {
					continue
				}
				if boundaryBefore(code, u[0]) {
					emit()
				}
			}
		}
		// Destructured: const {vibrate} = navigator.
		for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
			qualifier := ""
			if m[4] >= 0 {
				qualifier = code[m[4]:m[5]]
			}
			if !receiverOK(qualifier) {
				continue
			}
			name := "vibrate"
			if m[2] >= 0 {
				name = code[m[2]:m[3]]
			}
			useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
			for _, u := range useRe.FindAllStringIndex(code, -1) {
				if u[0] < m[1] || reassignedBetween(code, name, m[1], u[0]) {
					continue
				}
				if boundaryBefore(code, u[0]) {
					emit()
				}
			}
		}
	}
}

// reassignedBetween reports whether name is plainly
// reassigned in code[from:to] (compound assignment
// counts; comparison and declaration do not).
func reassignedBetween(code, name string, from, to int) bool {
	segment := code[from:to]
	quoted := regexp.QuoteMeta(name)
	// ++/--, destructuring assignment and for-of/in
	// rebinding all replace the alias just as plain
	// assignment does.
	for _, pattern := range []string{
		`(?:\+\+|--)\s*` + quoted + `\b`,
		`\b` + quoted + `\s*(?:\+\+|--)`,
		`[\[{][^\]}=]*\b` + quoted + `\b[^\]}=]*[\]}]\s*=`,
		`\bfor\s*\(\s*` + quoted + `\s+(?:of|in)\b`,
	} {
		if regexcache.MustCompile(pattern).MatchString(segment) {
			return true
		}
	}
	re := regexcache.MustCompile(`\b` + quoted +
		`\s*(?:\?\?|&&|\|\||\*\*|<<|>>>|>>|[+\-*/%&|^])?=`)
	for _, m := range re.FindAllStringIndex(segment, -1) {
		if m[0] == 0 {
			continue
		}
		// ==, === and => are not reassignment.
		if m[1] < len(segment) && (segment[m[1]] == '=' || segment[m[1]] == '>') {
			continue
		}
		return true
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
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f ||
			r >= 0x200b && r <= 0x200f || r == 0xfeff ||
			r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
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
