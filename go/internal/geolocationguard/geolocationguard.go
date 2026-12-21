// Package geolocationguard inventories Geolocation shapes in recorded
// HTML/JS bodies: navigator.geolocation.getCurrentPosition/watchPosition.
//
// Why it matters: Precise location is among the most sensitive data a page
// can hold; watchPosition is continuous tracking.
// Inventoried so a reviewer confirms the product need, gated
// behind secure contexts.
//
// Verdicts:
//   - geolocationguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - geolocationguard_get_position (quiet): geolocation.getCurrentPosition shape.
//   - geolocationguard_watch_position (quiet): geolocation.watchPosition shape.
//   - geolocationguard_clear_watch (quiet): geolocation.clearWatch shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package geolocationguard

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
	VerdictInsecureContext = "geolocationguard_insecure_context"
	VerdictGetPosition     = "geolocationguard_get_position"
	VerdictWatchPosition   = "geolocationguard_watch_position"
	VerdictClearWatch      = "geolocationguard_clear_watch"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated geolocationguard signal. Shapes carries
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
	// One entry, one line: control/format characters in
	// any field must not inject fake detail lines (wave 21).
	ids := normalizeLabel(strings.Join(e.Identities, ", "))
	shapes := normalizeLabel(strings.Join(e.Shapes, ", "))
	e.Method, e.Template = normalizeMethod(e.Method), normalizeLabel(e.Template)
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Geolocation (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Geolocation (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Geolocation shapes in served responses,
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

var (
	geoDirectRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*geolocation\s*\.\s*(getCurrentPosition|watchPosition|clearWatch)(?:\s*\.\s*(?:call|apply)\s*)?\s*\(`)
	// geoAliasRe tracks `const x = navigator.geolocation` (or a
	// destructured spelling) so a later x.method() still
	// inventories, while an untracked receiver stays inert.
	geoAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\s*\.\s*geolocation\b`)
	geoDestructureRe = regexp.MustCompile(
		`\{\s*geolocation(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*` + navigatorQualifier + `\b`)
	// geoFeatureRe is a method feature test on the
	// geolocation object itself.
	geoFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" + `\s+in\s+\(?\s*` + navigatorQualifier + `\s*\.\s*geolocation\b`)
	// geoMethodAliasRe / geoMethodDestructureRe track a
	// method taken off the geolocation object, so a later
	// bare call still inventories.
	geoMethodAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\s*\.\s*geolocation\s*\.\s*(getCurrentPosition|watchPosition|clearWatch)\b`)
	geoMethodDestructureRe = regexp.MustCompile(
		`\{\s*(getCurrentPosition|watchPosition|clearWatch)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*` + navigatorQualifier + `\s*\.\s*geolocation\b`)
	// geoNestedDestructureRe is a method destructured
	// through the geolocation object in one pattern:
	// const {geolocation: {watchPosition: wp}} = navigator.
	geoNestedDestructureRe = regexp.MustCompile(
		`\{\s*geolocation\s*:\s*\{\s*(getCurrentPosition|watchPosition|clearWatch)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*(?:,[^}]*)?\}\s*=\s*` + navigatorQualifier + `\b`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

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
	emitMethod := func(method string) {
		switch method {
		case "getCurrentPosition":
			emit(VerdictGetPosition, "geolocation.getCurrentPosition")
		case "watchPosition":
			emit(VerdictWatchPosition, "geolocation.watchPosition")
		case "clearWatch":
			emit(VerdictClearWatch, "geolocation.clearWatch")
		}
	}
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet, "olocation", "osition", "learWatch") {
			continue
		}
		code, literals := lexJS(snippet)
		for _, m := range geoDirectRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]])
			}
		}
		for _, m := range geoFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || !receiverEndsHere(code, m[1]) {
				continue
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			emitMethod(name)
		}
		aliases := map[string]bool{}
		for _, m := range geoAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
				strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
				continue
			}
			aliases[code[m[2]:m[3]]] = true
		}
		for _, m := range geoDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if !receiverEndsHere(code, m[1]) {
				continue
			}
			nav := strings.LastIndex(code[m[0]:m[1]], "navigator")
			if nav < 0 {
				continue
			}
			start := m[0] + nav
			prefix := strings.TrimSpace(code[:start])
			for _, q := range []string{"window.", "globalThis.", "self."} {
				if strings.HasSuffix(prefix, q) {
					start = strings.LastIndex(code[:start], strings.TrimSuffix(q, "."))
				}
			}
			if !boundaryBefore(code, start) {
				continue
			}
			alias := "geolocation"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			aliases[alias] = true
		}
		for alias := range aliases {
			aliasRe := regexp.MustCompile(regexp.QuoteMeta(alias) +
				`\s*\.\s*(getCurrentPosition|watchPosition|clearWatch)(?:\s*\.\s*(?:call|apply)\s*)?\s*\(`)
			for _, m := range aliasRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, m[0]) {
					emitMethod(code[m[2]:m[3]])
				}
			}
		}
		methodAliases := map[string]string{}
		for _, m := range geoMethodAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "(") ||
				strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
				continue
			}
			methodAliases[code[m[2]:m[3]]] = code[m[4]:m[5]]
		}
		for _, re := range []*regexp.Regexp{geoMethodDestructureRe, geoNestedDestructureRe} {
			for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
				if !receiverEndsHere(code, m[1]) {
					continue
				}
				nav := strings.LastIndex(code[m[0]:m[1]], "navigator")
				if nav < 0 {
					continue
				}
				start := m[0] + nav
				prefix := strings.TrimSpace(code[:start])
				for _, q := range []string{"window.", "globalThis.", "self."} {
					if strings.HasSuffix(prefix, q) {
						start = strings.LastIndex(code[:start], strings.TrimSuffix(q, "."))
					}
				}
				if !boundaryBefore(code, start) {
					continue
				}
				alias := code[m[2]:m[3]]
				if m[4] >= 0 {
					alias = code[m[4]:m[5]]
				}
				methodAliases[alias] = code[m[2]:m[3]]
			}
		}
		for alias, method := range methodAliases {
			callRe := regexp.MustCompile(regexp.QuoteMeta(alias) + `(?:\s*\.\s*(?:call|apply)\s*)?\s*\(`)
			for _, m := range callRe.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) {
					emitMethod(method)
				}
			}
		}
	}
}

// navigatorQualifier is navigator, optionally qualified
// by the global object (window., globalThis. or self.);
// bracket access is normalised to dot form by lexJS.
const navigatorQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?navigator`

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

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
}

// receiverEndsHere reports whether a feature-test
// receiver ending at i really ends there: a following
// member access ('x' in navigator.foo) tests a
// different object and stays inert.
func receiverEndsHere(code string, i int) bool {
	rest := strings.TrimSpace(code[i:])
	return !strings.HasPrefix(rest, ".") &&
		!strings.HasPrefix(rest, "[")
}

// memberAfterCall reports whether the call whose
// opening paren is at open is followed by a member
// access or index, so the assigned value is a member
// of the result, not the result itself.
func memberAfterCall(code string, open int) bool {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				rest := strings.TrimSpace(code[i+1:])
				return strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "[")
			}
		}
	}
	return false
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no keyword fragment and no unicode escape
// cannot contain a listed shape (every escape-spelled
// keyword carries a \u), so large benign bodies skip
// the lexer entirely.
func snippetMayMatch(snippet string, fragments ...string) bool {
	if strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, "'+") || strings.Contains(snippet, "+'") ||
		strings.Contains(snippet, `"+`) || strings.Contains(snippet, `+"`) {
		// Escape-spelled and literal-concatenated
		// keywords carry no plain fragment.
		return true
	}
	for _, fragment := range fragments {
		if strings.Contains(snippet, fragment) {
			return true
		}
	}
	return false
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
	host = foldHost(host)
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
