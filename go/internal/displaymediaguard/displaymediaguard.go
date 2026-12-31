// Package displaymediaguard inventories Screen Capture shapes in recorded
// HTML/JS bodies: navigator.mediaDevices.getDisplayMedia.
//
// Why it matters: Screen capture can record the whole desktop including
// other apps and credentials; inventoried as one of the most
// sensitive capture shapes, gated behind secure contexts.
//
// Verdicts:
//   - displaymediaguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - displaymediaguard_capture (quiet): getDisplayMedia shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package displaymediaguard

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
	VerdictInsecureContext = "displaymediaguard_insecure_context"
	VerdictCapture         = "displaymediaguard_capture"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated displaymediaguard signal. Shapes carries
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
	e = review28bCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses Screen Capture (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCapture:
		return fmt.Sprintf("%s %s uses Screen Capture (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses Screen Capture (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Screen Capture shapes in served responses,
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
		origin := review28bOriginKey(page)
		add := func(verdict string, loud bool, shape string) {
			method := review28bMethod(ex.Method)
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if a, b := strings.Join(out[i].Identities, "\x00"),
			strings.Join(out[j].Identities, "\x00"); a != b {
			return a < b
		}
		return out[i].Hits < out[j].Hits
	})
	return out
}

// globalQualifier is a chain of global-object spellings
// (review 2026-12-28b): repeated and frame qualifiers
// (top/parent/frames/opener, indexed frames) reach the
// same navigator on a same-origin frame.
const globalQualifier = `(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*`
const navigatorQualifier = globalQualifier + `navigator`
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
		code, literals := lexJS(snippet)
		code, literals = review29bNormalize(code, literals)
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
	return !isIdentByte(c) && c != '.' && c != ']' && c < 0x80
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

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings aggregate together and a
// label cannot inject detail lines.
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

// isLoopbackHost: hosts browsers treat as secure
// contexts even over http: localhost/*.localhost
// (trailing dot included), any 127/8 or ::1 spelling,
// and inet_aton spellings (127.1, 0x7f000001,
// 2130706433) with browser bounds on each part.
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

// callSuffix is a direct call, a .call/.apply
// indirection, or an immediately-invoked .bind
// (review 2026-12-28: those spellings evaded).
const callSuffix = `(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`

var (
	displayDirectRe  = regexp.MustCompile(navigatorQualifier + `\s*\.\s*mediaDevices\s*\.\s*getDisplayMedia` + callSuffix)
	displayFeatureRe = regexp.MustCompile(literalExpr + `\s+in\s+` + navigatorQualifier + `\s*\.\s*mediaDevices\b`)
	displayAliasRe   = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\s*\.\s*mediaDevices\b`)
)

var scanNeedles = []string{"getdisplaymedia", "mediadevices", "navigator", `\u`}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	for _, m := range displayDirectRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emit(VerdictCapture, "getDisplayMedia")
		}
	}
	for _, m := range displayFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == "getDisplayMedia" {
			emit(VerdictCapture, "getDisplayMedia")
		}
	}
	// Tracked mediaDevices alias: const md =
	// navigator.mediaDevices; md.getDisplayMedia().
	// A bare/untracked receiver stays inert.
	for _, m := range displayAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		alias := code[m[2]:m[3]]
		re := regexcache.MustCompile(regexp.QuoteMeta(alias) +
			`\s*\.\s*getDisplayMedia` + callSuffix)
		for _, mm := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, mm[0]) {
				emit(VerdictCapture, "getDisplayMedia")
			}
		}
	}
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
