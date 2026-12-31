// Package contactsguard inventories Contact Picker shapes in recorded
// HTML/JS bodies: navigator.contacts.select.
//
// Why it matters: The contact picker reads the user's address book — names,
// emails, phone numbers — so any page asking is handling
// third-party personal data; browsers gate it behind secure
// contexts and a user gesture.
//
// Verdicts:
//   - contactsguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - contactsguard_select (quiet): contacts.select shape.
//   - contactsguard_properties (quiet): contacts.getProperties shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package contactsguard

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
	VerdictInsecureContext = "contactsguard_insecure_context"
	VerdictSelect          = "contactsguard_select"
	VerdictProperties      = "contactsguard_properties"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated contactsguard signal. Shapes carries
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
		return fmt.Sprintf("%s %s uses Contact Picker (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSelect, VerdictProperties:
		return fmt.Sprintf("%s %s uses Contact Picker (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses Contact Picker (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Contact Picker shapes in served responses,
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
// (review 2026-12-28b): frame qualifiers top/parent/
// frames/opener and indexed frames (frames[0], window[0])
// reach the same navigator on a same-origin frame.
const globalQualifier = `(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*`
const navigatorQualifier = globalQualifier + `navigator`

// literalExpr is a string literal, a '+' concatenation,
// or a template literal with literal interpolations
// (adjacent placeholders after lexing).
const literalExpr = "(\x01[0-9]+\x02(?:\\s*\\+?\\s*\x01[0-9]+\x02)*)"

// callSuffix is a direct call, a .call/.apply
// indirection, or an immediately-invoked .bind.
const callSuffix = `(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`

const identPat = `[A-Za-z_$][A-Za-z0-9_$]*`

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
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet) {
			continue
		}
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

var (
	contactsDirectRe  = regexp.MustCompile(navigatorQualifier + `\s*\.\s*contacts\s*\.\s*(select|getProperties)` + callSuffix)
	contactsFeatureRe = regexp.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+` + navigatorQualifier + `\b`)
	contactsMethFeat  = regexp.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+` + navigatorQualifier + `\s*\.\s*contacts\b`)

	// Alias bindings (wave 44): a variable bound to
	// navigator, to navigator.contacts, or to a bound
	// contacts method is the same shape at its use
	// sites. Snippet-local; reassignment/scope are
	// not modelled, as in the sibling guards.
	navAliasRe         = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\b`)
	contactsAliasRe    = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*contacts\b`)
	contactsDestructRe = regexp.MustCompile(`\{[^{}]*\bcontacts\s*(?::\s*(` + identPat + `))?[^{}]*\}\s*=\s*` + globalQualifier + `navigator\b`)
	boundMethodRe      = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*contacts\s*\.\s*(select|getProperties)\s*\.\s*bind\s*\(`)
	methodAliasRe      = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*contacts\s*\.\s*(select|getProperties)\b`)
)

var scanNeedles = []string{"contacts", "navigator", `\u`}

// snippetMayMatch is the keyword prefilter, applied to
// the extracted (entity/percent-decoded) snippet, not
// the raw body: a snippet with no contacts/navigator
// fragment, no unicode escape and no literal
// concatenation cannot contain a listed shape
// (escape- and concat-spelled keywords carry one of
// those markers), so large benign snippets skip the
// lexer entirely.
func snippetMayMatch(snippet string) bool {
	lower := strings.ToLower(snippet)
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return strings.Contains(snippet, "+") &&
		strings.ContainsAny(snippet, "'\"`")
}

func scanCode(code string, literals []string, emit func(verdict, shape string)) {
	emitMethod := func(name string) {
		if name == "getProperties" {
			emit(VerdictProperties, "contacts.getProperties")
		} else if name == "select" {
			emit(VerdictSelect, "contacts.select")
		}
	}
	for _, m := range contactsDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	scanReflectApply(code, emitMethod)
	for _, m := range contactsFeatureRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == "contacts" {
			emit(VerdictSelect, "navigator.contacts")
		}
	}
	for _, m := range contactsMethFeat.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitMethod(literalName(literals, code[m[2]:m[3]]))
		}
	}
	// Alias use sites: nav.contacts.method(, c.method(,
	// feature checks against either alias, a bound
	// method called directly, and an unbound method
	// alias invoked via .call/.apply (a bare unbound
	// call throws in browsers, so it is not counted).
	nav, contacts, bound, method := collectAliases(code)
	feature := func(re *regexp.Regexp, want string, emitFn func(string)) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && literalName(literals, code[m[2]:m[3]]) == want {
				emitFn(want)
			}
		}
	}
	for _, name := range nav {
		q := regexp.QuoteMeta(name)
		re := regexcache.MustCompile(q + `\s*\.\s*contacts\s*\.\s*(select|getProperties)` + callSuffix)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]])
			}
		}
		feature(regexcache.MustCompile(`\(?\s*`+literalExpr+`\s*\)?\s+in\s+`+q+`\b`),
			"contacts", func(string) { emit(VerdictSelect, "navigator.contacts") })
		methFeat := regexcache.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+` + q + `\s*\.\s*contacts\b`)
		for _, m := range methFeat.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(literalName(literals, code[m[2]:m[3]]))
			}
		}
	}
	for _, name := range contacts {
		q := regexp.QuoteMeta(name)
		re := regexcache.MustCompile(q + `\s*\.\s*(select|getProperties)` + callSuffix)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]])
			}
		}
		methFeat := regexcache.MustCompile(`\(?\s*` + literalExpr + `\s*\)?\s+in\s+` + q + `\b`)
		for _, m := range methFeat.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(literalName(literals, code[m[2]:m[3]]))
			}
		}
	}
	for name, meth := range bound {
		re := regexcache.MustCompile(regexp.QuoteMeta(name) + `\s*\(`)
		for _, m := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(meth)
			}
		}
	}
	for name, meth := range method {
		re := regexcache.MustCompile(regexp.QuoteMeta(name) + `\s*\.\s*(?:call|apply)\s*\(`)
		for _, m := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(meth)
			}
		}
	}
}

// collectAliases finds snippet-local bindings of the
// shapes above. A binding whose right-hand side
// continues into a member/call (c = navigator.contacts
// .select) binds that member, not the object, and is
// rejected here (method bindings are separate).
func collectAliases(code string) (nav, contacts []string, bound, method map[string]string) {
	bound = map[string]string{}
	method = map[string]string{}
	seen := map[string]bool{}
	addName := func(dst *[]string, kind, name string) {
		// Cap tracked aliases per kind so a body with
		// thousands of bindings cannot force a
		// per-alias rescan of the whole snippet.
		if name == "" || len(*dst) >= 64 || seen[kind+"\x00"+name] {
			return
		}
		switch name {
		case "navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener":
			return
		}
		seen[kind+"\x00"+name] = true
		*dst = append(*dst, name)
	}
	collect := func(re *regexp.Regexp, dst *[]string, kind string) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
				continue
			}
			addName(dst, kind, code[m[2]:m[3]])
		}
	}
	collect(navAliasRe, &nav, "nav")
	collect(contactsAliasRe, &contacts, "contacts")
	for _, m := range contactsDestructRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
			continue
		}
		name := "contacts"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		addName(&contacts, "contacts", name)
	}
	for _, m := range boundMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			if len(bound) < 64 {
				bound[code[m[2]:m[3]]] = code[m[4]:m[5]]
			}
		}
	}
	for _, m := range methodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		rest := strings.TrimSpace(code[m[1]:])
		if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") ||
			(strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, ".bind")) {
			continue
		}
		if len(method) < 64 {
			method[code[m[2]:m[3]]] = code[m[4]:m[5]]
		}
	}
	return nav, contacts, bound, method
}

// memberOrCallAfter reports whether the expression at
// end continues into a member access or call.
func memberOrCallAfter(code string, end int) bool {
	rest := strings.TrimSpace(code[end:])
	return strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") ||
		strings.HasPrefix(rest, "(")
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
