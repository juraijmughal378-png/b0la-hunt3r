// Package screenguard inventories Fullscreen shapes in recorded
// HTML/JS bodies: requestFullscreen and friends.
//
// Why it matters: Fullscreen is the classic credential-phishing stage prop —
// a fake browser chrome inside a fullscreen page harvests
// passwords; inventoried so a reviewer checks what the page
// does once it owns the screen.
//
// Verdicts:
//   - screenguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - screenguard_request (quiet): element requestFullscreen
//     shape, vendor prefixes included.
//   - screenguard_exit (quiet): document exitFullscreen shape,
//     vendor prefixes included.
//   - screenguard_change_event (quiet): fullscreenchange
//     listener or handler shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package screenguard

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
	VerdictInsecureContext = "screenguard_insecure_context"
	VerdictRequest         = "screenguard_request"
	VerdictExit            = "screenguard_exit"
	VerdictChangeEvent     = "screenguard_change_event"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated screenguard signal. Shapes carries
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
// Fields are scrubbed at render time so a hand-built
// entry cannot inject lines/control junk or fake a
// second identity; Analyze-produced entries render
// unchanged.
func (e Entry) Detail() string {
	method := normalizeMethod(e.Method)
	template := cleanDetailField(e.Template)
	identities := []string{}
	for _, identity := range e.Identities {
		if identity = normalizeLabel(identity); identity != "" {
			identities = append(identities, identity)
		}
	}
	ids := strings.Join(identities, ", ")
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		if shape = cleanDetailField(shape); shape != "" {
			cleanShapes = append(cleanShapes, shape)
		}
	}
	shapes := strings.Join(cleanShapes, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Fullscreen (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Fullscreen (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		method, template, shapes, e.Hits, ids, e.Statuses)
}

// cleanDetailField drops control/format runes from a
// string about to be printed in a detail line and
// collapses whitespace runs, so no field can inject a
// second line.
func cleanDetailField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// Analyze inventories Fullscreen shapes in served responses,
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
	// screenReqRe needs an element receiver: a bare
	// requestFullscreen() is not a global and throws.
	// .call/.apply/.bind and a parenthesised reference
	// ((el.requestFullscreen)()) name the same method.
	screenReqRe = regexp.MustCompile(
		`\.\s*(requestFullscreen|webkitRequestFullscreen|webkitRequestFullScreen|mozRequestFullScreen|msRequestFullscreen)(?:\s*\.\s*(?:call|apply|bind))?\s*\)?\s*\(`)
	// screenExitRe needs the document: el.exitFullscreen
	// is not the API, and foo.document stays inert via
	// the boundary check. Group 1 is the global qualifier.
	screenExitRe = regexp.MustCompile(
		`\(?\s*((?:window|globalThis|self)\s*\.\s*)?\(?\s*document\s*\)?\s*\.\s*(exitFullscreen|webkitExitFullscreen|mozCancelFullScreen|msExitFullscreen)(?:\s*\.\s*(?:call|apply|bind))?\s*\)?\s*\(`)
	// The .call/.apply spellings carry the event name as
	// the second argument (apply: first array element).
	screenEventRe = regexp.MustCompile(
		`((?:window|globalThis|self)\s*\.\s*)?(\(?\s*document\s*\)?\s*\.\s*)?addEventListener(?:\s*\.\s*call\s*\(\s*[^,()]*,\s*|\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*|\s*\(\s*)` +
			"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
	screenHandlerRe = regexp.MustCompile(
		`((?:window|globalThis|self)\s*\.\s*)?(\(?\s*document\s*\)?\s*\.\s*)?on(fullscreenchange|webkitfullscreenchange|mozfullscreenchange|MSFullscreenChange)\s*=`)
	// screenDocAliasRe tracks `const doc = document` so a
	// later `doc.exitFullscreen()` still inventories.
	screenDocAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*((?:window|globalThis|self)\s*\.\s*)?document\b`)
	screenDocDestructureRe = regexp.MustCompile(
		`\{\s*document\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	screenRealAssignRe = regexp.MustCompile(
		`^(?:var|let|const)\s+document\s*=\s*(?:window|globalThis|self)\s*\.\s*document\b`)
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
	emitEvent := func(name string) {
		switch name {
		case "fullscreenchange", "webkitfullscreenchange",
			"mozfullscreenchange", "MSFullscreenChange":
			emit(VerdictChangeEvent, name)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		// A locally declared document shadows the global:
		// only global-qualified document shapes count, and
		// bare addEventListener/onfullscreenchange (window)
		// are unaffected.
		shadowed := shadowedName(code, "document", screenRealAssignRe)
		for _, m := range screenReqRe.FindAllStringSubmatchIndex(code, -1) {
			emit(VerdictRequest, code[m[2]:m[3]])
		}
		for _, m := range screenExitRe.FindAllStringSubmatchIndex(code, -1) {
			if shadowed && m[2] < 0 {
				continue
			}
			// A match opening with '(' is a parenthesised
			// document reference, evaluated wherever it
			// sits (foo(document.exitFullscreen()) calls
			// it); a bare match must not be glued to a
			// preceding identifier or dot (foo.document).
			if code[m[0]] == '(' || boundaryBefore(code, m[0]) {
				emit(VerdictExit, code[m[4]:m[5]])
			}
		}
		for _, m := range screenEventRe.FindAllStringSubmatchIndex(code, -1) {
			if shadowed && m[4] >= 0 && m[2] < 0 {
				continue
			}
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
				continue
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[6]:m[7]], -1) {
				name += literalValue(literals, p[1])
			}
			emitEvent(name)
		}
		for _, m := range screenHandlerRe.FindAllStringSubmatchIndex(code, -1) {
			if shadowed && m[4] >= 0 && m[2] < 0 {
				continue
			}
			if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
				continue
			}
			if boundaryBefore(code, m[0]) {
				emitEvent(code[m[6]:m[7]])
			}
		}
		// Document aliases count only after their definition
		// and before any reassignment; a member assignment
		// (foo.doc = ...) binds no local.
		aliasDefs := map[string][]int{}
		for _, m := range screenDocAliasRe.FindAllStringSubmatchIndex(code, -1) {
			alias := code[m[2]:m[3]]
			if alias == "document" || !boundaryBefore(code, m[2]) ||
				shadowed && m[4] < 0 {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			aliasDefs[alias] = append(aliasDefs[alias], m[1])
		}
		for _, m := range screenDocDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			alias := code[m[2]:m[3]]
			aliasDefs[alias] = append(aliasDefs[alias], m[1])
		}
		for alias, defEnds := range aliasDefs {
			q := regexp.QuoteMeta(alias)
			valid := func(useStart int) bool {
				if !boundaryBefore(code, useStart) {
					return false
				}
				for _, defEnd := range defEnds {
					if aliasUseValid(code, alias, defEnd, useStart) {
						return true
					}
				}
				return false
			}
			exitRe := regexp.MustCompile(`\(?\s*` + q +
				`\s*\)?\s*\.\s*(exitFullscreen|webkitExitFullscreen|mozCancelFullScreen|msExitFullscreen)(?:\s*\.\s*(?:call|apply|bind))?\s*\)?\s*\(`)
			for _, m := range exitRe.FindAllStringSubmatchIndex(code, -1) {
				if valid(m[0]) {
					emit(VerdictExit, code[m[2]:m[3]])
				}
			}
			handlerRe := regexp.MustCompile(`\(?\s*` + q +
				`\s*\)?\s*\.\s*on(fullscreenchange|webkitfullscreenchange|mozfullscreenchange|MSFullscreenChange)\s*=`)
			for _, m := range handlerRe.FindAllStringSubmatchIndex(code, -1) {
				if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
					continue
				}
				if valid(m[0]) {
					emitEvent(code[m[2]:m[3]])
				}
			}
			eventRe := regexp.MustCompile(`\(?\s*` + q +
				`\s*\)?\s*\.\s*addEventListener(?:\s*\.\s*call\s*\(\s*[^,()]*,\s*|\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*|\s*\(\s*)` +
				"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
			for _, m := range eventRe.FindAllStringSubmatchIndex(code, -1) {
				if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
					continue
				}
				name := ""
				for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
					name += literalValue(literals, p[1])
				}
				if valid(m[0]) {
					emitEvent(name)
				}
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

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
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
		// A percent-decoded control/format character in a
		// segment must not inject lines into a Detail.
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if len(parts) >= 24 {
			// Bound the template: a path with thousands
			// of segments must not print unbounded.
			parts = append(parts, "{id}")
			break
		}
		if isIDShaped(seg) || len(seg) > 48 {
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
func shadowedName(code, name string, realAssign *regexp.Regexp) bool {
	if !strings.Contains(code, name) {
		return false
	}
	q := regexp.QuoteMeta(name)
	if regexp.MustCompile(`\b(?:class|function)\s+` + q + `\b`).MatchString(code) {
		return true
	}
	if regexp.MustCompile(`\bcatch\s*\(\s*` + q + `\b`).MatchString(code) {
		return true
	}
	if regexp.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`).MatchString(code) {
		return true
	}
	paramRe := regexp.MustCompile(
		`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)` +
			`|\([^)]*\b` + q + `\b[^)]*\)\s*=>`)
	if paramRe.MatchString(code) {
		return true
	}
	declRe := regexp.MustCompile(`\b(?:var|let|const)\s+` + q + `\b`)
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
	destRe := regexp.MustCompile(
		`\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?` + q + `\s*(?:[,}=])[^}]*\}\s*=`)
	exactRe := regexp.MustCompile(`^\{\s*` + q + `\s*[,}]`)
	globalRe := regexp.MustCompile(`^(?:window|globalThis|self)\b`)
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
	reassignRe := regexp.MustCompile(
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
