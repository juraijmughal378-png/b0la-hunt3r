// Package audioguard inventories Web Audio shapes in recorded
// HTML/JS bodies: AudioContext/OfflineAudioContext.
//
// Why it matters: AudioContext rendering differences are a classic
// fingerprinting primitive, and unexpected audio is an abuse
// vector; inventoried so a reviewer separates media playback
// from fingerprinting shapes.
//
// Verdicts:
//   - audioguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - audioguard_context (quiet): new AudioContext shape.
//   - audioguard_offline_context (quiet): new OfflineAudioContext shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package audioguard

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
	VerdictInsecureContext = "audioguard_insecure_context"
	VerdictContext         = "audioguard_context"
	VerdictOfflineContext  = "audioguard_offline_context"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated audioguard signal. Shapes carries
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
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes, "new AudioContext", "new OfflineAudioContext"), ", ")
	method := reviewMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	hits := reviewClampNonNeg(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web Audio (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
	if e.Verdict != VerdictContext && e.Verdict != VerdictOfflineContext {
		return fmt.Sprintf("%s %s carries an unjudged %s signal (%s) — no verdict is claimed; %d hit(s), identities %s, statuses %v",
			method, template, "Web Audio", shapes, hits, ids, statuses)
	}
	return fmt.Sprintf("%s %s uses Web Audio (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		method, template, shapes, hits, ids, statuses)
}

// Analyze inventories Web Audio shapes in served responses,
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
			if identity := normalizeLabel(ex.IdentityLabel); identity != "" {
				g.identities[identity] = true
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

// ctorPatterns are construction shapes for the listed
// constructors: a bare or global-qualified `new` (with
// or without parentheses) and Reflect.construct.
// Matches glued to an identifier or a dot on either
// side are lookalikes, not the global constructor.
// Capture groups: 1 = global qualifier name (may be
// empty), 2 = constructor name as spelled. Both are
// checked against snippet-local shadowing in scan.
// top, parent, frames and opener are window objects
// (an indexed window is a child frame, window[0]
// being frames[0]), so they qualify the platform
// constructor like window does (2026-12-28c).
const ctorQualifier = `(?:(window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)?`

var ctorPatterns = []struct {
	re      *regexp.Regexp
	verdict string
	shape   string
}{
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + ctorQualifier + `((?:webkit)?AudioContext)`), VerdictContext, "new AudioContext"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*(?:\?\.)?\s*\(\s*(?:\(\s*)*` + ctorQualifier + `((?:webkit)?AudioContext)`), VerdictContext, "new AudioContext"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + ctorQualifier + `(OfflineAudioContext)`), VerdictOfflineContext, "new OfflineAudioContext"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*(?:\?\.)?\s*\(\s*(?:\(\s*)*` + ctorQualifier + `(OfflineAudioContext)`), VerdictOfflineContext, "new OfflineAudioContext"},
}

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape / HTML entity
// spelling one, or a global qualifier for a bracket-
// concatenated name); bodies without any cannot match,
// so skip the lex entirely.
var scanNeedles = []string{
	"audio", "window", "globalthis", "self", `\u`, "&#",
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

// Constructor alias shapes: const AC = window.AudioContext;
// new AC(). Assignments and uses are processed in source
// order, so a use before the assignment, or after the
// alias is reassigned, does not count.
var (
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasUseRe = regexp.MustCompile(
		`(?:new\s*(?:\(\s*)*|(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*Reflect\s*\.\s*construct\s*(?:\?\.)?\s*\(\s*(?:\(\s*)*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*` + ctorQualifier +
		`((?:webkit)?AudioContext|OfflineAudioContext)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	// Chained assignment prefix: B = A = AudioContext.
	aliasChainRe = regexp.MustCompile(
		`^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=`)
	// Destructured constructor: const {AudioContext: AC}
	// = window; (source must be a global object spelling).
	aliasDestructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*((?:webkit)?AudioContext|OfflineAudioContext)\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^}]*)?\}\s*=\s*(window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*`)
)

// shadowRes are snippet-local binding shapes for the
// names scan cares about: a declared/parameter/
// destructured AudioContext (or window) is somebody
// else's object, not the platform constructor. A
// declaration from the real constructor still counts
// through alias tracking (const AudioContext =
// window.AudioContext), because scanAliases tracks it
// while the direct shape is suppressed.
var shadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{
		"AudioContext", "webkitAudioContext",
		"OfflineAudioContext", "window", "globalThis",
		"self", "Reflect", "top", "parent", "frames", "opener",
	} {
		out[name] = []*regexp.Regexp{
			regexcache.MustCompile(`\b(?:const|let|var|class|function|import|catch)\s*\(?\s*` + name + `\b`),
			regexcache.MustCompile(`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + name + `\b`),
			regexcache.MustCompile(`\b` + name + `\s*=>`),
			regexcache.MustCompile(`\([^)]*\b` + name + `\b[^)]*\)\s*=>`),
			regexcache.MustCompile(`\b(?:const|let|var)\s*(?:\{(?:[^}]*?,)?\s*` + name + `\s*(?:[,}=])|\{[^}]*:\s*` + name + `\s*(?:[,}=])|\[(?:[^\]]*?,)?\s*` + name + `\s*(?:[,=\]]))`),
			regexcache.MustCompile(`\bcatch\s*\(\s*\{[^}]*\b` + name + `\b`),
		}
	}
	return out
}()

func shadowedName(code, name string) bool {
	if !strings.Contains(code, name) {
		return false
	}
	for _, re := range shadowRes[name] {
		if re.MatchString(code) {
			return true
		}
	}
	return false
}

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
		code, literals := lexJS(snippet)
		code, literals = review29bNormalize(code, literals)
		_ = literals
		shadowCache := map[string]bool{}
		shadowed := func(name string) bool {
			if v, ok := shadowCache[name]; ok {
				return v
			}
			v := shadowedName(code, name)
			shadowCache[name] = v
			return v
		}
		for _, p := range ctorPatterns {
			for _, m := range p.re.FindAllStringSubmatchIndex(code, -1) {
				if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
					continue
				}
				qualifier, ctor := "", code[m[4]:m[5]]
				if m[2] >= 0 {
					qualifier = code[m[2]:m[3]]
				}
				if qualifier != "" && shadowed(qualifier) {
					continue
				}
				if qualifier == "" && shadowed(ctor) {
					continue
				}
				if strings.Contains(code[m[0]:m[1]], "Reflect") &&
					(shadowed("Reflect") ||
						shadowedQualifierPrefix(code[m[0]:m[1]], shadowed)) {
					continue
				}
				emit(p.verdict, p.shape)
			}
		}
		scanAliases(code, shadowed, emit)
	}
}

func scanAliases(code string, shadowed func(string) bool, emit func(verdict, shape string)) {
	type alias struct{ verdict, shape string }
	type event struct {
		at     int
		assign bool
		name   string
		rhs    string
		logic  string // "", "||", "??" or "&&"
		preset *alias // destructured constructor
	}
	var events []event
	// Destructured constructors first: assignment-shaped
	// text inside one (a default value) is not a
	// reassignment of the bound name.
	var destructureSpans [][2]int
	for _, m := range aliasDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed(code[m[6]:m[7]]) {
			continue
		}
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		name := code[m[2]:m[3]]
		if m[4] >= 0 {
			name = code[m[4]:m[5]]
		}
		a := alias{VerdictContext, "new AudioContext"}
		if code[m[2]:m[3]] == "OfflineAudioContext" {
			a = alias{VerdictOfflineContext, "new OfflineAudioContext"}
		}
		events = append(events, event{
			at: m[0], assign: true, name: name, preset: &a,
		})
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
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) ||
			inDestructure(m[0]) {
			continue
		}
		logic := ""
		if m[4] >= 0 {
			logic = code[m[4]:m[5]]
		}
		events = append(events, event{
			at: m[0], assign: true, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: logic,
		})
	}
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
			continue
		}
		if shadowedQualifierPrefix(code[m[0]:m[1]], shadowed) {
			continue
		}
		switch name := code[m[2]:m[3]]; name {
		case "AudioContext", "webkitAudioContext", "OfflineAudioContext":
			if !shadowed(name) {
				continue // direct shape, already counted
			}
			// Shadowed spelling: counts only if alias
			// tracking proved it holds the real ctor.
		}
		events = append(events, event{
			at: m[0], name: code[m[2]:m[3]],
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]alias{}
	for _, e := range events {
		if !e.assign {
			if a, ok := tracked[e.name]; ok {
				emit(a.verdict, a.shape)
			}
			continue
		}
		if e.preset != nil {
			tracked[e.name] = *e.preset
			continue
		}
		// Chained assignment: B = A = AudioContext binds
		// the same value to B as to A.
		rhs := e.rhs
		for range 4 {
			loc := aliasChainRe.FindStringIndex(rhs)
			if loc == nil || isCompareOrArrow(rhs, loc[1]) {
				break
			}
			rhs = rhs[loc[1]:]
		}
		if m := aliasRHSRe.FindStringSubmatch(rhs); m != nil {
			qualifier, ctor := m[1], m[2]
			if qualifier != "" && shadowed(qualifier) {
				// Fake global object: fall through.
			} else if qualifier == "" && shadowed(ctor) {
				if a, ok := tracked[ctor]; ok {
					tracked[e.name] = a
					continue
				}
				// Shadowed bare name, not proven real.
			} else {
				if ctor == "OfflineAudioContext" {
					tracked[e.name] = alias{VerdictOfflineContext, "new OfflineAudioContext"}
				} else {
					tracked[e.name] = alias{VerdictContext, "new AudioContext"}
				}
				continue
			}
		}
		if m := aliasCopyRHSRe.FindStringSubmatch(rhs); m != nil {
			if a, ok := tracked[m[1]]; ok {
				tracked[e.name] = a
				continue
			}
		}
		// ||= and ??= keep a truthy/non-nullish tracked
		// constructor; plain = and &&= replace it.
		if e.logic != "||" && e.logic != "??" {
			delete(tracked, e.name)
		}
	}
}

// shadowedQualifierPrefix reports whether the qualifier
// chain before Reflect in match spells a locally bound
// window/frame name (const top = {...};
// top.Reflect.construct(...) is somebody else's Reflect).
func shadowedQualifierPrefix(match string, shadowed func(string) bool) bool {
	i := strings.Index(match, "Reflect")
	if i < 0 {
		return false
	}
	prefix := match[:i]
	for _, name := range []string{
		"window", "globalThis", "self", "top", "parent", "frames", "opener",
	} {
		if (strings.Contains(prefix, name+".") ||
			strings.Contains(prefix, name+"[")) && shadowed(name) {
			return true
		}
	}
	return false
}

// isCompareOrArrow reports whether the = ending at i
// is really ==, === or =>, not an assignment.
func isCompareOrArrow(code string, i int) bool {
	return i < len(code) && (code[i] == '=' || code[i] == '>')
}

// globalQualifier is an optional global/frame-object
// qualifier chain (window., top., frames[0]., ...,
// 2026-12-29); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*`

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
	if c == '?' && i+1 < len(code) && code[i+1] == '.' {
		return false // new Name?.() is not valid JS
	}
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

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and
// blanking controls (including U+2028/U+2029), so
// padded spellings aggregate and no label can inject
// Detail lines or fake extra identities.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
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
	// Browsers IDNA-fold fullwidth spellings and read
	// U+3002/U+FF61 as label dots before resolving.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61:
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
			if r < 0x20 || r == 0x7f || r == 0x85 ||
				r == 0x2028 || r == 0x2029 ||
				r >= 0x200b && r <= 0x200f || r == 0xfeff ||
				r >= 0x202a && r <= 0x202e {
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
