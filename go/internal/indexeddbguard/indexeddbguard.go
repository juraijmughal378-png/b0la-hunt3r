// Package indexeddbguard inventories IndexedDB shapes in recorded
// HTML/JS bodies: indexedDB.open/deleteDatabase/databases.
//
// Why it matters: IndexedDB is persistent structured storage that survives
// cookie clearing — a tracking and data-retention surface a
// reviewer inventories beside localStorage shapes; databases()
// enumerates existing database names.
//
// Verdicts:
//   - indexeddbguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - indexeddbguard_open (quiet): indexedDB.open shape.
//   - indexeddbguard_delete (quiet): indexedDB.deleteDatabase shape.
//   - indexeddbguard_databases (quiet): indexedDB.databases shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package indexeddbguard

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
	VerdictInsecureContext = "indexeddbguard_insecure_context"
	VerdictOpen            = "indexeddbguard_open"
	VerdictDelete          = "indexeddbguard_delete"
	VerdictDatabases       = "indexeddbguard_databases"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated indexeddbguard signal. Shapes carries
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
		e.Verdict == VerdictOpen ||
		e.Verdict == VerdictDelete ||
		e.Verdict == VerdictDatabases) {
		return fmt.Sprintf("%s %s carries an unjudged indexeddbguard verdict (%s) — no shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses IndexedDB (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses IndexedDB (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories IndexedDB shapes in served responses,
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

// idbMethodRe matches a call on the global indexedDB
// object (bare or window/globalThis/self-qualified,
// legacy webkit/moz spellings included). A member
// lookalike such as foo.indexedDB stays inert via the
// boundary check, and a bare reference without a call
// is not a use.
// Groups: 1/3 qualifier (parenthesised/plain), 2/4 the
// factory name, 5 the method. A parenthesised receiver
// ((indexedDB).open) is the same object; requiring the
// paren in the match keeps foo(indexedDB).open inert
// via the boundary check.
var idbMethodRe = regexp.MustCompile(
	`(?:\(\s*((?:window|globalThis|self)\s*\.\s*)?(indexedDB|webkitIndexedDB|mozIndexedDB)\s*\)` +
		`|((?:window|globalThis|self)\s*\.\s*)?(indexedDB|webkitIndexedDB|mozIndexedDB))` +
		`\s*\.\s*(open|deleteDatabase|databases)\s*` +
		`(?:\.\s*(?:call|apply)\s*|\.\s*bind\s*\([^()]*\)\s*)?\(`)

// Alias shapes: const idb = indexedDB; idb.open(...).
// Assignments and uses are processed in source order, so
// a use before the assignment, or after the alias is
// reassigned to something else, does not count. A
// destructured method (const {open} = indexedDB) is
// deliberately not tracked: calling it unbound throws
// in browsers, so it is not a working use.
var (
	idbPath          = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*`
	idbAssignRe      = regexp.MustCompile(`(` + idbPath + `)\s*(\?\?|\|\||&&)?=`)
	idbAliasMethodRe = regexp.MustCompile(`(?:\(\s*(` + idbPath + `)\s*\)|(` + idbPath + `))\s*\.\s*(open|deleteDatabase|databases)\s*(?:\.\s*(?:call|apply)\s*|\.\s*bind\s*\([^()]*\)\s*)?\(`)
	idbRHSRe         = regexp.MustCompile(`^\s*(?:\(\s*)*((?:window|globalThis|self)\s*\.\s*)?(indexedDB|webkitIndexedDB|mozIndexedDB)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	// const {indexedDB: idb} = window destructures the
	// factory itself off the global object.
	idbDestructureRe = regexp.MustCompile(
		`\{\s*(?:indexedDB|webkitIndexedDB|mozIndexedDB)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:,[^}]*)?\}\s*=\s*(?:\(\s*)?(window|globalThis|self)\b`)
	idbCopyRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*(` + idbPath + `)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
)

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape / HTML entity
// spelling one, or a global qualifier for a bracket-
// concatenated name); bodies without any cannot match,
// so skip the lex entirely.
var scanNeedles = []string{
	"indexeddb", "indexed", "window", "globalthis",
	"self", `\u`, "&#",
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

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(method string) {
		verdict := VerdictOpen
		switch method {
		case "deleteDatabase":
			verdict = VerdictDelete
		case "databases":
			verdict = VerdictDatabases
		}
		if insecure {
			add(VerdictInsecureContext, true, "indexedDB."+method)
		} else {
			add(verdict, false, "indexedDB."+method)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		code = reviewCNormalize(code, literals)
		shadowed := map[string]bool{}
		for _, name := range []string{"indexedDB", "webkitIndexedDB",
			"mozIndexedDB", "window", "globalThis", "self",
			"top", "parent", "frames", "opener", "document"} {
			shadowed[name] = shadowedGlobal(code, name)
		}
		code = h29NormalizeFrameFactory(code, shadowed)
		for _, m := range idbMethodRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) ||
				receiverShadowed(code, m, shadowed) {
				continue
			}
			emit(code[m[10]:m[11]])
		}
		scanAliases(code, shadowed, emit)
		reviewCBoundAliases(code, func(recv string) bool {
			if i := strings.Index(recv, "."); i >= 0 {
				return !shadowed[strings.TrimSpace(recv[:i])]
			}
			return !shadowed[strings.TrimSpace(recv)]
		}, emit)
	}
}

// scanAliases tracks variables assigned the indexedDB
// object itself and counts method calls on them, in
// source order.
func scanAliases(code string, shadowed map[string]bool, emit func(method string)) {
	type event struct {
		at     int
		assign bool
		direct bool
		path   string
		rhs    string
		logic  bool
		method string
	}
	var events []event
	for _, m := range idbAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) {
			continue
		}
		events = append(events, event{
			at: m[0], assign: true,
			path:  normalizePath(code[m[2]:m[3]]),
			rhs:   code[m[1]:],
			logic: m[4] >= 0,
		})
	}
	for _, m := range idbAliasMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		path := ""
		if m[2] >= 0 {
			path = normalizePath(code[m[2]:m[3]])
		} else {
			path = normalizePath(code[m[4]:m[5]])
		}
		if isDirectIDBReceiver(path) {
			continue // already counted by idbMethodRe
		}
		events = append(events, event{
			at: m[0], path: path, method: code[m[6]:m[7]],
		})
	}
	for _, m := range idbDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed[code[m[4]:m[5]]] {
			continue
		}
		if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
			continue // window.something, not the global
		}
		alias := "indexedDB"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		events = append(events, event{
			at: m[0], assign: true, direct: true, path: alias,
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]bool{}
	for _, e := range events {
		if !e.assign {
			if tracked[e.path] {
				emit(e.method)
			}
			continue
		}
		switch {
		case e.direct:
			tracked[e.path] = true
		case rhsIsRealFactory(e.rhs, shadowed):
			tracked[e.path] = true
		case isCopyOfTracked(e.rhs, tracked):
			tracked[e.path] = true
		case !e.logic:
			delete(tracked, e.path)
		}
	}
}

func isCopyOfTracked(rhs string, tracked map[string]bool) bool {
	m := idbCopyRHSRe.FindStringSubmatch(rhs)
	return m != nil && tracked[normalizePath(m[1])]
}

func isDirectIDBReceiver(path string) bool {
	switch path {
	case "indexedDB", "webkitIndexedDB", "mozIndexedDB",
		"window.indexedDB", "globalThis.indexedDB",
		"self.indexedDB", "window.webkitIndexedDB",
		"window.mozIndexedDB":
		return true
	}
	return false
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

// receiverShadowed reports whether an idbMethodRe match
// names a locally shadowed factory or global qualifier.
func receiverShadowed(code string, m []int, shadowed map[string]bool) bool {
	qual, name := "", ""
	for _, pair := range [][2]int{{2, 4}, {6, 8}} {
		if m[pair[1]] >= 0 {
			name = code[m[pair[1]]:m[pair[1]+1]]
			if m[pair[0]] >= 0 {
				qual = strings.Trim(code[m[pair[0]]:m[pair[0]+1]], " \t\n\r.")
			}
		}
	}
	if qual != "" {
		return shadowed[qual]
	}
	return shadowed[name]
}

// rhsIsRealFactory reports whether an assignment RHS is
// the real factory (not a shadowed local of that name).
func rhsIsRealFactory(rhs string, shadowed map[string]bool) bool {
	m := idbRHSRe.FindStringSubmatch(rhs)
	if m == nil {
		return false
	}
	if m[1] != "" {
		return !shadowed[strings.Trim(m[1], " \t\n\r.")]
	}
	return !shadowed[m[2]]
}

// shadowedGlobal reports whether a global name is
// locally shadowed; a declaration initialised from the
// real global (const indexedDB = window.indexedDB,
// const window = globalThis) is not a shadow.
func shadowedGlobal(code, name string) bool {
	var real *regexp.Regexp
	switch name {
	case "window":
		real = regexcache.MustCompile(`^(?:var|let|const)\s+window\s*=\s*(?:globalThis|self)\b`)
	case "globalThis":
		real = regexcache.MustCompile(`^(?:var|let|const)\s+globalThis\s*=\s*(?:window|self)\b`)
	case "self":
		real = regexcache.MustCompile(`^(?:var|let|const)\s+self\s*=\s*(?:window|globalThis)\b`)
	default:
		real = regexcache.MustCompile(`^(?:var|let|const)\s+` + name +
			`\s*=\s*(?:window|globalThis|self)\s*\.\s*` + name + `\b`)
	}
	return shadowedName(code, name, real)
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
	if importBindsName(code, name) {
		return true
	}
	q := regexp.QuoteMeta(name)
	if regexcache.MustCompile(`\b(?:class|function)\s+` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`\bcatch\s*\(\s*` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`).MatchString(code) {
		return true
	}
	// [^()] not [^)]: a call argument list containing
	// the name and a later arrow (call(navigator, ()=>{}))
	// is not a parameter list.
	paramRe := regexcache.MustCompile(
		`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
			`|\([^()]*\b` + q + `\b[^()]*\)\s*=>`)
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
