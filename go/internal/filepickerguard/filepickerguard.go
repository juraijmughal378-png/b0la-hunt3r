// Package filepickerguard inventories File System Access picker shapes in recorded
// HTML/JS bodies: showOpenFilePicker/showSaveFilePicker/showDirectoryPicker.
//
// Why it matters: These pickers hand a page real file handles — the save and
// directory shapes can write outside the download sandbox,
// so a reviewer confirms the flow is the product's own and
// browsers gate them behind secure contexts.
//
// Verdicts:
//   - filepickerguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - filepickerguard_save_picker (quiet): showSaveFilePicker shape.
//   - filepickerguard_directory_picker (quiet): showDirectoryPicker shape.
//   - filepickerguard_open_picker (quiet): showOpenFilePicker shape.
//   - filepickerguard_create_writable (quiet): handle.createWritable shape.
//   - filepickerguard_filesystem_handle (quiet):
//     getAsFileSystemHandle shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package filepickerguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext  = "filepickerguard_insecure_context"
	VerdictSavePicker       = "filepickerguard_save_picker"
	VerdictDirectoryPicker  = "filepickerguard_directory_picker"
	VerdictOpenPicker       = "filepickerguard_open_picker"
	VerdictCreateWritable   = "filepickerguard_create_writable"
	VerdictFileSystemHandle = "filepickerguard_filesystem_handle"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated filepickerguard signal. Shapes carries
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
	e = review28cCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses File System Access picker (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses File System Access picker (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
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
		origin := review28cOriginKey(page)
		add := func(verdict string, loud bool, shape string) {
			method := review28cMethod(ex.Method)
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
			if label := review28cLabel(ex.IdentityLabel); label != "" {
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

var (
	// The optional .call/.apply tail and the
	// immediately-invoked .bind tail: these are ordinary
	// function objects, so name.call(window) and
	// name.bind(window)() invoke the picker exactly as
	// name() does (2026-12-28 review; bind 2026-12-29).
	// A bind that is never invoked stays a bare
	// reference and does not match.
	pickerRe = regexp.MustCompile(
		`((?:(?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*)(showSaveFilePicker|showDirectoryPicker|showOpenFilePicker)(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`)
	createWritableRe = regexp.MustCompile(`\.\s*createWritable(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`)
	fsHandleRe       = regexp.MustCompile(`\.\s*getAsFileSystemHandle(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`)
	pickerFeatureRe  = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s*\\(?\\s*(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\\s*\\[\\s*[0-9]+\\s*\\])*)")
	// pickerAliasRe tracks `const save = window.showSaveFilePicker`
	// so a later `save()` still inventories.
	pickerAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*((?:(?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*)(showSaveFilePicker|showDirectoryPicker|showOpenFilePicker)\b`)
	pickerDestructureRe = regexp.MustCompile(
		`\{\s*(showSaveFilePicker|showDirectoryPicker|showOpenFilePicker)\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,[^}]*)?\}\s*=\s*(?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	// boundAliasRestRe is the tail of a bound-alias
	// definition: const save = window.showSaveFilePicker
	// .bind(window); — the alias holds the picker, so a
	// later save() counts, while the definition alone
	// emits nothing.
	boundAliasRestRe = regexp.MustCompile(`^\.\s*bind\s*\([^()]*\)\s*(?:[;,)\]}]|$)`)
)

var pickerNames = []string{
	"showSaveFilePicker", "showDirectoryPicker", "showOpenFilePicker",
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert. A picker
// counts when called (bare or global-qualified) or
// feature-tested; a bare reference is not a use, and a
// member lookalike (foo.showSaveFilePicker) stays inert
// via the boundary check.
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
	emitPicker := func(name string) {
		switch name {
		case "showSaveFilePicker":
			emit(VerdictSavePicker, name)
		case "showDirectoryPicker":
			emit(VerdictDirectoryPicker, name)
		case "showOpenFilePicker":
			emit(VerdictOpenPicker, name)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		code = h29bNormalizeReflectGet(code, literals)
		// A locally declared picker shadows that global:
		// only its global-qualified shape counts.
		shadowed := map[string]bool{}
		for _, name := range pickerNames {
			shadowed[name] = shadowedName(code, name, shadowResFor(name).realAssign)
		}
		for _, m := range pickerRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[4]:m[5]]
			if shadowed[name] && m[2] == m[3] {
				continue
			}
			if boundaryBefore(code, m[0]) {
				emitPicker(name)
			}
		}
		// Aliases count only after their definition and
		// before any reassignment; a member assignment
		// (foo.save = ...) binds no local.
		type aliasDef struct {
			picker string
			defEnd int
		}
		aliasDefs := map[string][]aliasDef{}
		for _, m := range pickerAliasRe.FindAllStringSubmatchIndex(code, -1) {
			alias, picker := code[m[2]:m[3]], code[m[6]:m[7]]
			if alias == picker || !boundaryBefore(code, m[2]) || shadowed[picker] && m[4] == m[5] {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") &&
				!boundAliasRestRe.MatchString(rest) {
				continue
			}
			aliasDefs[alias] = append(aliasDefs[alias], aliasDef{picker, m[1]})
		}
		for _, m := range pickerDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			alias := code[m[4]:m[5]]
			if alias == code[m[2]:m[3]] {
				continue
			}
			aliasDefs[alias] = append(aliasDefs[alias],
				aliasDef{code[m[2]:m[3]], m[1]})
		}
		for alias, defs := range aliasDefs {
			useRe := regexcache.MustCompile(regexp.QuoteMeta(alias) +
				`(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`)
			for _, m := range useRe.FindAllStringIndex(code, -1) {
				if !boundaryBefore(code, m[0]) {
					continue
				}
				for _, def := range defs {
					if aliasUseValid(code, alias, def.defEnd, m[0]) {
						emitPicker(def.picker)
						break
					}
				}
			}
		}
		for _, m := range pickerFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue // 'x' in window.foo tests the member
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			emitPicker(name)
		}
		for range createWritableRe.FindAllStringIndex(code, -1) {
			emit(VerdictCreateWritable, "handle.createWritable")
		}
		for range fsHandleRe.FindAllStringIndex(code, -1) {
			emit(VerdictFileSystemHandle, "getAsFileSystemHandle")
		}
	}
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

// shadowedName reports whether name is locally declared in
// the snippet (class/function/var/let/const, parameter,
// catch binding or destructuring binding), so a bare use
// is the local value, not the browser global. A
// declaration initialised from the real global (matched
// by realAssign, anchored at the declaration) is not a
// shadow. Snippet-level: a parameter shadow suppresses
// bare uses snippet-wide, preferring a missed quiet
// signal over a loud false positive.
type shadowRes struct {
	realAssign, classFn, catchRe, arrowRe, paramRe, declRe, destRe *regexp.Regexp
}

var (
	shadowExactRe  = regexp.MustCompile(`^\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[,}]`)
	shadowGlobalRe = regexp.MustCompile(`^(?:window|globalThis|self)\b`)
	shadowCache    sync.Map // name -> *shadowRes
)

// shadowResFor compiles the per-name shadow patterns
// once: picker names are a fixed small set, and
// recompiling seven regexps per snippet per name was
// the Collect hotspot at 10k-exchange scale
// (2026-12-18 profile). Only the fixed picker names are
// stored (2026-12-23 adversarial review): the cache was
// unbounded and its bound rested on every caller passing
// a constant, so a future caller feeding recorded names
// would grow it without limit, seven compiled regexps
// per distinct name. Any other name compiles uncached.
func shadowResFor(name string) *shadowRes {
	cacheable := false
	for _, picker := range pickerNames {
		if name == picker {
			cacheable = true
			break
		}
	}
	if cacheable {
		if v, ok := shadowCache.Load(name); ok {
			return v.(*shadowRes)
		}
	}
	q := regexp.QuoteMeta(name)
	res := &shadowRes{
		realAssign: regexcache.MustCompile(
			`^(?:var|let|const)\s+` + q +
				`\s*=\s*(?:window|globalThis|self)\s*\.\s*` + q + `\b`),
		classFn: regexcache.MustCompile(`\b(?:class|function)\s+` + q + `\b`),
		catchRe: regexcache.MustCompile(`\bcatch\s*\(\s*` + q + `\b`),
		arrowRe: regexcache.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`),
		paramRe: regexcache.MustCompile(
			`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)` +
				`|\([^)]*\b` + q + `\b[^)]*\)\s*=>`),
		declRe: regexcache.MustCompile(`\b(?:var|let|const)\s+` + q + `\b`),
		destRe: regexcache.MustCompile(
			`\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?` + q + `\s*(?:[,}=])[^}]*\}\s*=`),
	}
	if !cacheable {
		return res
	}
	actual, _ := shadowCache.LoadOrStore(name, res)
	return actual.(*shadowRes)
}

func shadowedName(code, name string, realAssign *regexp.Regexp) bool {
	if !strings.Contains(code, name) {
		return false
	}
	res := shadowResFor(name)
	if res.classFn.MatchString(code) {
		return true
	}
	if res.catchRe.MatchString(code) {
		return true
	}
	if res.arrowRe.MatchString(code) {
		return true
	}
	if res.paramRe.MatchString(code) {
		return true
	}
	for _, m := range res.declRe.FindAllStringIndex(code, -1) {
		if realAssign != nil {
			if loc := realAssign.FindStringIndex(code[m[0]:]); loc != nil && loc[0] == 0 {
				rest := strings.TrimSpace(code[m[0]+loc[1]:])
				if !strings.HasPrefix(rest, ".") || boundAliasRestRe.MatchString(rest) {
					continue
				}
			}
		}
		return true
	}
	for _, m := range res.destRe.FindAllStringIndex(code, -1) {
		rest := strings.TrimSpace(code[m[1]:])
		if em := shadowExactRe.FindStringSubmatch(code[m[0]:]); em != nil && em[1] == name {
			if loc := shadowGlobalRe.FindStringIndex(rest); loc != nil &&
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
