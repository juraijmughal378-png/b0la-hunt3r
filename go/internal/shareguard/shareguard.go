// Package shareguard inventories Web Share shapes in recorded
// HTML/JS bodies: navigator.share.
//
// Why it matters: The share sheet can move page content — including URLs
// that may carry tokens — into other apps; a cross-origin
// share URL is a trust decision, and browsers gate the API
// behind secure contexts.
//
// Verdicts:
//   - shareguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - shareguard_share (quiet): navigator.share shape.
//   - shareguard_can_share (quiet): navigator.canShare shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package shareguard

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
)

const (
	VerdictInsecureContext = "shareguard_insecure_context"
	VerdictShare           = "shareguard_share"
	VerdictCanShare        = "shareguard_can_share"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated shareguard signal. Shapes carries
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
		return fmt.Sprintf("%s %s uses Web Share (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web Share (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web Share shapes in served responses,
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

const navigatorQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?navigator`
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?`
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
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines (or fake a
// second identity) into a rendered detail:
// control/format characters drop, commas and every
// unicode space fold to one ASCII space.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) || r == ',' {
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

// isLoopbackHost: hosts browsers treat as secure
// contexts even over http: localhost/*.localhost
// (trailing dot included), any 127/8 or ::1 spelling,
// and inet_aton spellings (127.1, 0x7f000001,
// 2130706433) with browser bounds on each part.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(foldHost(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - 0xfee0
		case r == '。' || r == '｡':
			return '.'
		}
		return r
	}, host)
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
	shareDirectRe  = regexp.MustCompile(navigatorQualifier + `\s*\.\s*(share|canShare)\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	shareTypeofRe  = regexp.MustCompile(`typeof\s*(?:\(\s*){0,2}` + navigatorQualifier + `\s*\.\s*(share|canShare)`)
	shareFeatureRe = regexp.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+\(?\s*` + navigatorQualifier + `\b`)
)

var scanNeedles = []string{"share", "navigator", `\u`, "&#", "%"}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	shadowed := shadowedNames(code)
	// A match through a shadowed binding (let navigator,
	// a parameter named window, ...) is the page's own
	// object, not the platform API; a qualified global
	// still counts under a bare shadow and vice versa.
	qualifierOK := func(match string) bool {
		for _, q := range []string{"window", "globalThis", "self"} {
			if strings.Contains(match, q) {
				return !shadowed[q]
			}
		}
		return !shadowed["navigator"]
	}
	emitMethod := func(name string) {
		if name == "canShare" {
			emit(VerdictCanShare, "navigator.canShare")
		} else if name == "share" {
			emit(VerdictShare, "navigator.share")
		}
	}
	for _, m := range shareDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareTypeofRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			qualifierOK(code[m[0]:m[1]]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	for _, m := range shareFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && qualifierOK(code[m[0]:m[1]]) {
			emitMethod(literalName(literals, code[m[2]:m[3]]))
		}
	}
}

// shadowedNames reports which of the global names the
// shapes rely on are locally bound in this snippet:
// declarations, destructuring declarations, function and
// arrow parameters, catch bindings and imports. The
// check is snippet-wide and conservative (a binding in
// an unrelated scope suppresses the bare name), because
// a false inventory entry is worse than a missed one.
var shadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{"navigator", "window", "globalThis", "self"} {
		for _, pat := range []string{
			`\b(?:const|let|var|class|function|import)\s*\*?\s*` + name + `\b`,
			`\b(?:const|let|var)\s*[\[{][^}\]]*\b` + name + `\b`,
			`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + name + `\b[^)]*\)`,
			`\([^)]*\b` + name + `\b[^)]*\)\s*=>`,
			`\b` + name + `\s*=>`,
			`\bcatch\s*\(\s*\{?\s*` + name + `\b`,
			`\bimport\s*\{[^}]*\b` + name + `\b`,
		} {
			out[name] = append(out[name], regexp.MustCompile(pat))
		}
	}
	return out
}()

func shadowedNames(code string) map[string]bool {
	out := map[string]bool{}
	for name, res := range shadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				out[name] = true
				break
			}
		}
	}
	return out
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
			if r < 0x20 || r == 0x7f || unicode.IsSpace(r) ||
				unicode.Is(unicode.Cf, r) {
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
