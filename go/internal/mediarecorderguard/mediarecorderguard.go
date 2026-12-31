// Package mediarecorderguard inventories MediaRecorder shapes in recorded
// HTML/JS bodies: new MediaRecorder, MediaRecorder.isTypeSupported.
//
// Why it matters: MediaRecorder captures microphone/camera streams to blobs
// — the recording half of media capture, inventoried so a
// reviewer traces where recordings go.
//
// Verdicts:
//   - mediarecorderguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - mediarecorderguard_recorder (quiet): new MediaRecorder or
//     feature-test shape.
//   - mediarecorderguard_is_type_supported (quiet):
//     MediaRecorder.isTypeSupported shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package mediarecorderguard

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
	VerdictInsecureContext = "mediarecorderguard_insecure_context"
	VerdictRecorder        = "mediarecorderguard_recorder"
	VerdictIsTypeSupported = "mediarecorderguard_is_type_supported"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated mediarecorderguard signal. Shapes carries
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
	if !(e.Verdict == VerdictInsecureContext ||
		e.Verdict == VerdictRecorder ||
		e.Verdict == VerdictIsTypeSupported) {
		return fmt.Sprintf("%s %s carries an unjudged mediarecorderguard verdict (%s) — no shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses MediaRecorder (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses MediaRecorder (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories MediaRecorder shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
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
			key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     reviewOriginKey(ex.URL),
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
	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

var (
	recorderCtorRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*` + globalQualifier + `MediaRecorder`)
	recorderReflectRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `MediaRecorder`)
	recorderSupportedRe = regexp.MustCompile(
		globalQualifier + `MediaRecorder\s*\.\s*isTypeSupported\s*\(`)
	recorderCtorQualifiedRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*(?:window|globalThis|self)\s*\.\s*MediaRecorder`)
	recorderReflectQualifiedRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:window|globalThis|self)\s*\.\s*MediaRecorder`)
	recorderSupportedQualifiedRe = regexp.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*MediaRecorder\s*\.\s*isTypeSupported\s*\(`)
	recorderTypeofQualifiedRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?(?:window|globalThis|self)\s*\.\s*MediaRecorder`)
	recorderRealAssignRe = regexp.MustCompile(
		`^(?:var|let|const)\s+MediaRecorder\s*=\s*(?:window|globalThis|self)\s*\.\s*MediaRecorder\b`)
	recorderDestructureRe = regexp.MustCompile(
		`\{\s*MediaRecorder\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	recorderFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s*\\(?\\s*(?:window|globalThis|self)\\b")
	recorderTypeofRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?` + globalQualifier + `MediaRecorder`)
	// recorderAliasRe tracks `const MR = window.MediaRecorder`
	// so a later `new MR()` still inventories.
	recorderAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*((?:window|globalThis|self)\s*\.\s*)?MediaRecorder\b`)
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
	for _, snippet := range extractJS(body) {
		code, literals := lexJSStringEval29(snippet)
		code = reviewCNormalize(code, literals)
		code = normalize20261229b(code, literals)
		// A locally declared MediaRecorder shadows the
		// global: only global-qualified shapes count.
		shadowed := shadowedName(code, "MediaRecorder", recorderRealAssignRe)
		ctorRes := []*regexp.Regexp{recorderCtorRe, recorderReflectRe}
		supportedRe, typeofRe := recorderSupportedRe, recorderTypeofRe
		if shadowed {
			ctorRes = []*regexp.Regexp{recorderCtorQualifiedRe, recorderReflectQualifiedRe}
			supportedRe, typeofRe = recorderSupportedQualifiedRe, recorderTypeofQualifiedRe
		}
		for _, re := range ctorRes {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
					emit(VerdictRecorder, "new MediaRecorder")
				}
			}
		}
		// Aliases: `const MR = window.MediaRecorder` or
		// destructured from the global. A use counts only
		// after its definition and before any reassignment;
		// a member assignment (foo.MR = ...) binds no local.
		aliasDefs := map[string][]int{}
		for _, m := range recorderAliasRe.FindAllStringSubmatchIndex(code, -1) {
			alias := code[m[2]:m[3]]
			if alias == "MediaRecorder" || !boundaryBefore(code, m[2]) {
				continue
			}
			if shadowed && m[4] < 0 {
				continue // bare RHS is the local shadow
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			aliasDefs[alias] = append(aliasDefs[alias], m[1])
		}
		for _, m := range recorderDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			alias := code[m[2]:m[3]]
			aliasDefs[alias] = append(aliasDefs[alias], m[1])
		}
		for alias, defEnds := range aliasDefs {
			q := regexp.QuoteMeta(alias)
			useRes := []struct {
				re      *regexp.Regexp
				verdict string
				shape   string
			}{
				{regexcache.MustCompile(`new\s*(?:\(\s*)*` + q + `\b`),
					VerdictRecorder, "new MediaRecorder"},
				{regexcache.MustCompile(q + `\s*\.\s*isTypeSupported\s*\(`),
					VerdictIsTypeSupported, "MediaRecorder.isTypeSupported"},
			}
			for _, use := range useRes {
				for _, am := range use.re.FindAllStringIndex(code, -1) {
					if !boundaryBefore(code, am[0]) {
						continue
					}
					for _, defEnd := range defEnds {
						if aliasUseValid(code, alias, defEnd, am[0]) {
							emit(use.verdict, use.shape)
							break
						}
					}
				}
			}
		}
		for _, m := range supportedRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emit(VerdictIsTypeSupported, "MediaRecorder.isTypeSupported")
			}
		}
		for _, m := range recorderFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue // 'x' in window.foo tests the member
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			if name == "MediaRecorder" {
				emit(VerdictRecorder, "MediaRecorder")
			}
		}
		for _, m := range typeofRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
				emit(VerdictRecorder, "MediaRecorder")
			}
		}
	}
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

// shadowedName reports whether name is locally declared in
// the snippet (class/function/var/let/const, parameter,
// catch binding or destructuring binding), so a bare use
// is the local value, not the browser global. A
// declaration initialised from the real global (matched
// by realAssign, anchored at the declaration) is not a
// shadow. Snippet-level: a parameter shadow suppresses
// bare uses snippet-wide, preferring a missed quiet
// signal over a loud false positive.
func shadowedName(code, name string, realAssign *regexp.Regexp) bool {
	if !strings.Contains(code, name) {
		return false
	}
	q := regexp.QuoteMeta(name)
	if importBindsName(code, name) {
		return true
	}
	if regexcache.MustCompile(`\b(?:class|function)\s+` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`\bcatch\s*\(\s*` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`).MatchString(code) {
		return true
	}
	paramRe := regexcache.MustCompile(
		`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)` +
			`|\([^)]*\b` + q + `\b[^)]*\)\s*=>`)
	if paramRe.MatchString(code) {
		return true
	}
	declRe := regexcache.MustCompile(`\b(?:var|let|const)\s+` + q + `\b`)
	for _, m := range declRe.FindAllStringIndex(code, -1) {
		if realAssign != nil {
			if loc := realAssign.FindStringIndex(code[m[0]:]); loc != nil && loc[0] == 0 {
				rest := strings.TrimSpace(code[m[0]+loc[1]:])
				if !strings.HasPrefix(rest, ".") {
					continue
				}
			}
		}
		return true
	}
	destRe := regexcache.MustCompile(
		`\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?` + q + `\s*(?:[,}=])[^}]*\}\s*=`)
	exactRe := regexcache.MustCompile(`^\{\s*` + q + `\s*[,}]`)
	globalRe := regexcache.MustCompile(`^(?:window|globalThis|self)\b`)
	for _, m := range destRe.FindAllStringIndex(code, -1) {
		rest := strings.TrimSpace(code[m[1]:])
		if exactRe.MatchString(code[m[0]:]) {
			if loc := globalRe.FindStringIndex(rest); loc != nil &&
				!strings.HasPrefix(strings.TrimSpace(rest[loc[1]:]), ".") {
				continue
			}
		}
		return true
	}
	return false
}

// aliasUseValid reports whether an alias use at useStart
// can still hold the value bound at defEnd: the use must
// follow the definition and no reassignment of the alias
// may intervene.
func aliasUseValid(code, alias string, defEnd, useStart int) bool {
	if useStart < defEnd {
		return false
	}
	q := regexp.QuoteMeta(alias)
	reassignRe := regexcache.MustCompile(
		`\b` + q + `\s*(=|\+=|-=|\*=|/=|%=|\+\+|--)` +
			`|\+\+\s*` + q + `\b|--\s*` + q + `\b`)
	segment := code[defEnd:useStart]
	for _, m := range reassignRe.FindAllStringSubmatchIndex(segment, -1) {
		if m[0] > 0 && segment[m[0]-1] == '.' {
			continue // member assignment, not the local alias
		}
		if m[2] >= 0 && segment[m[2]:m[3]] == "=" && m[1] < len(segment) &&
			(segment[m[1]] == '=' || segment[m[1]] == '>') {
			continue // comparison or arrow parameter
		}
		return false
	}
	return true
}

// importBindsName reports whether a static import binds
// name locally (default, namespace or named binding), so
// a bare use is the imported value, not the global.
// Importing under another name (MediaRecorder as MR)
// leaves the global live; a side-effect or dynamic
// import binds nothing. The module specifier is a
// literal placeholder in lexed code.
func importBindsName(code, name string) bool {
	clauseRe := regexcache.MustCompile(
		"\\bimport\\s+(?:type\\s+)?([^\\x01;]*?)\\s+from\\s*\\x01")
	for _, m := range clauseRe.FindAllStringSubmatch(code, -1) {
		clause := strings.TrimSpace(m[1])
		if i := strings.Index(clause, "{"); i >= 0 {
			head := strings.TrimSpace(
				strings.TrimSuffix(strings.TrimSpace(clause[:i]), ","))
			if head == name {
				return true
			}
			end := strings.LastIndex(clause, "}")
			if end < i {
				continue
			}
			for _, entry := range strings.Split(clause[i+1:end], ",") {
				fields := strings.Fields(entry)
				if len(fields) > 1 && fields[0] == "type" &&
					fields[1] != "as" {
					fields = fields[1:]
				}
				binding := ""
				if len(fields) == 1 {
					binding = fields[0]
				} else if len(fields) == 3 && fields[1] == "as" {
					binding = fields[2]
				}
				if binding == name {
					return true
				}
			}
			continue
		}
		fields := strings.Fields(clause)
		if len(fields) == 1 && fields[0] == name {
			return true
		}
		if len(fields) == 3 && fields[0] == "*" &&
			fields[1] == "as" && fields[2] == name {
			return true
		}
		if len(fields) > 0 && strings.TrimSuffix(fields[0], ",") == name {
			return true
		}
	}
	return false
}
