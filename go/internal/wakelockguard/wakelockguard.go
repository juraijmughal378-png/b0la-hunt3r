// Package wakelockguard inventories Screen Wake Lock shapes in recorded
// HTML/JS bodies: navigator.wakeLock.request.
//
// Why it matters: A wake lock keeps the screen on — benign for video and
// recipes, abused by cryptominers and engagement bait to
// keep a tab working; inventoried so a reviewer can ask why
// this page needs it.
//
// Verdicts:
//   - wakelockguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - wakelockguard_request (quiet): wakeLock.request shape.
//   - wakelockguard_sentinel (quiet): WakeLockSentinel shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package wakelockguard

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
	VerdictInsecureContext = "wakelockguard_insecure_context"
	VerdictRequest         = "wakelockguard_request"
	VerdictSentinel        = "wakelockguard_sentinel"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated wakelockguard signal. Shapes carries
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
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes, "navigator.wakeLock", "wakeLock.request", "WakeLockSentinel"), ", ")
	if e.Verdict != VerdictInsecureContext && e.Verdict != VerdictRequest && e.Verdict != VerdictSentinel {
		return fmt.Sprintf("%s %s wakelockguard shape could not be judged from the recording; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Screen Wake Lock (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Screen Wake Lock (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Screen Wake Lock shapes in served responses,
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
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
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
	hit := bracketStringRe.MatchString(body)
	for _, needle := range scanNeedles {
		if hit || strings.Contains(lower, needle) {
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
	raw = review28bCleanPageURL(raw)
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
func normalizeLabel(label string) string { return reviewLabel(label) }

func normalizeMethod(method string) string { return reviewMethod(method) }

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

// bracketStringRe spots string-key member access, which
// can spell every name here split across concatenated
// literals (['w'+'akeLock']) with no needle fragment.
var bracketStringRe = regexp.MustCompile("\\[\\s*['\"`]")

var (
	// Group 1 (direct) / group 2 (feature) is the global
	// qualifier, absent for a bare navigator spelling.
	wakeDirectRe    = regexp.MustCompile(`(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*wakeLock\s*\.\s*request\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
	wakeFeatureRe   = regexp.MustCompile(literalExpr + `\s+in\s+(?:(window|globalThis|self)\s*\.\s*)?navigator\b`)
	wakeReqFeatRe   = regexp.MustCompile(literalExpr + `\s+in\s+(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*wakeLock\b`)
	navigatorDeclRe = regexp.MustCompile(
		`\b(?:const|let|var|class|function)\s+navigator\b|\bfunction\s*[A-Za-z_$]*\s*\([^)]*\bnavigator\b|\bnavigator\s*=>|\([^)]*\bnavigator\b[^)]*\)\s*=>|\bcatch\s*\(\s*navigator\b|\bimport\s+navigator\b|\bimport\s*\{[^}]*\bnavigator\s*[,}]|\b(?:const|let|var)\s*[\[{][^\]}]*\bnavigator\s*[,=\]}]`)
	navigatorFromGlobalRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+navigator\s*=\s*(?:window|globalThis|self)\s*\.\s*navigator\b|\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?\s*,\s*)*navigator\s*(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	wakeAliasBindRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*wakeLock(?:\s*\.\s*request)?\s*(?:;|,|$)`)
	wakeDestructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?\s*,\s*)*wakeLock(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?(?:\s*=[^,{}]*)?(?:\s*,[^{}]*)?\}\s*=\s*(?:(window|globalThis|self)\s*\.\s*)?navigator\b`)
	sentinelFeatRe = regexp.MustCompile(literalExpr + `\s+in\s+(?:window|globalThis|self)\b`)
	sentinelTypeof = regexp.MustCompile(`typeof\s*(?:\(\s*)*` + globalQualifier + `WakeLockSentinel`)
	sentinelInstOf = regexp.MustCompile(`instanceof\s+(?:\(\s*)*` + globalQualifier + `WakeLockSentinel`)
	sentinelQualRe = regexp.MustCompile(`(?:window|globalThis|self)\s*\.\s*WakeLockSentinel`)
)

var scanNeedles = []string{"wakelock", "sentinel", "navigator", `\u`,
	"eval", "function", "settimeout", "setinterval", "import"}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	// A local binding of navigator shadows the global for
	// bare spellings; qualified spellings still count.
	shadowed := navigatorDeclRe.MatchString(code) &&
		!navigatorFromGlobalRe.MatchString(code)
	for _, m := range wakeDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[2] < 0 {
			continue
		}
		if boundaryBefore(code, m[0]) {
			emit(VerdictRequest, "wakeLock.request")
		}
	}
	for _, m := range wakeFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[4] < 0 {
			continue
		}
		if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == "wakeLock" {
			emit(VerdictRequest, "navigator.wakeLock")
		}
	}
	for _, m := range wakeReqFeatRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[4] < 0 {
			continue
		}
		if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == "request" {
			emit(VerdictRequest, "wakeLock.request")
		}
	}
	// Aliases: const wl = navigator.wakeLock; wl.request()
	// and const r = navigator.wakeLock.request; r(), order-
	// and reassignment-checked.
	for _, m := range wakeAliasBindRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[4] < 0 {
			continue
		}
		name := code[m[2]:m[3]]
		if name == "navigator" {
			continue
		}
		fnAlias := strings.Contains(code[m[0]:m[1]], "request")
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
			`\s*\.\s*request\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
		if fnAlias {
			useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
		}
		for _, u := range useRe.FindAllStringIndex(code, -1) {
			if u[0] < m[1] || reassignedBetween(code, name, m[1], u[0]) {
				continue
			}
			if boundaryBefore(code, u[0]) {
				emit(VerdictRequest, "wakeLock.request")
			}
		}
	}
	// Destructured: const {wakeLock} = navigator.
	for _, m := range wakeDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[4] < 0 {
			continue
		}
		name := "wakeLock"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
			`\s*\.\s*request\s*(?:\.\s*(?:call|apply)\s*\(|\.\s*bind\s*\([^()]*\)\s*\(|\()`)
		for _, u := range useRe.FindAllStringIndex(code, -1) {
			if u[0] < m[1] || reassignedBetween(code, name, m[1], u[0]) {
				continue
			}
			if boundaryBefore(code, u[0]) {
				emit(VerdictRequest, "wakeLock.request")
			}
		}
	}
	for _, m := range sentinelFeatRe.FindAllStringSubmatchIndex(code, -1) {
		if literalName(literals, code[m[2]:m[3]]) == "WakeLockSentinel" {
			emit(VerdictSentinel, "WakeLockSentinel")
		}
	}
	for _, re := range []*regexp.Regexp{sentinelTypeof, sentinelInstOf} {
		for _, m := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
				emit(VerdictSentinel, "WakeLockSentinel")
			}
		}
	}
	for _, m := range sentinelQualRe.FindAllStringIndex(code, -1) {
		// typeof(window.WakeLockSentinel) already counted
		// above; parentheses between keyword and qualifier
		// must not double-count it.
		before := strings.TrimSpace(code[:m[0]])
		for strings.HasSuffix(before, "(") {
			before = strings.TrimSpace(strings.TrimSuffix(before, "("))
		}
		if strings.HasSuffix(before, "typeof") || strings.HasSuffix(before, "instanceof") {
			continue
		}
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
			emit(VerdictSentinel, "WakeLockSentinel")
		}
	}
}

// reassignedBetween reports whether name is plainly
// reassigned in code[from:to] (compound assignment,
// ++/--, destructuring and for-of/in rebinding count;
// comparison and declaration do not).
func reassignedBetween(code, name string, from, to int) bool {
	segment := code[from:to]
	quoted := regexp.QuoteMeta(name)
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
