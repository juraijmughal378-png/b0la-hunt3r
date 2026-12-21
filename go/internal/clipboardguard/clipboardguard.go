// Package clipboardguard inventories clipboard API
// shapes in recorded HTML/JS bodies: clipboard reads,
// clipboard writes, the legacy execCommand copy path,
// and — the loud shape — a writeText whose argument is
// sourced directly from document.cookie or the page
// location.
//
// Why it matters: the clipboard is a cross-application
// channel users paste into terminals, chats and other
// sites without inspecting. A page that silently writes
// its own cookie string or full location (query string
// and fragment often carry tokens) into the clipboard
// turns the user's next paste into a leak. Clipboard
// reads are the mirror risk: whatever the user copied
// elsewhere — a password, a key — becomes readable by
// the page. Both shapes are visible in the recorded
// body, so they can be inventoried offline.
//
// Verdicts:
//   - clipboardguard_write_sensitive_source (loud):
//     clipboard.writeText or clipboard.write with a
//     document.cookie source in the same call argument
//     (a location source is quiet copy-link inventory).
//   - clipboardguard_read (quiet): clipboard.read or
//     clipboard.readText.
//   - clipboardguard_write (quiet): clipboard.write or
//     writeText with no sensitive source in the call.
//   - clipboardguard_exec_command_copy (quiet): the
//     legacy document.execCommand("copy") path.
//
// Source categories are recorded; clipboard contents,
// cookie values and URLs never are. Signals, not
// findings: the sensitive source may flow through a
// variable this scan does not trace (simple
// snippet-local aliases are traced), and a direct write
// may be a user-clicked "copy session link" button — a
// human confirms.
package clipboardguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictWriteSensitiveSource = "clipboardguard_write_sensitive_source"
	VerdictRead                 = "clipboardguard_read"
	VerdictWrite                = "clipboardguard_write"
	VerdictExecCommandCopy      = "clipboardguard_exec_command_copy"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated clipboardguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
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
	switch e.Verdict {
	case VerdictWriteSensitiveSource:
		return fmt.Sprintf("%s %s writes a cookie/location-sourced value to the clipboard (%s) — the user's next paste anywhere can leak it; signal only: it may be a user-clicked copy button; fix if confirmed: never place cookie strings or token-bearing URLs on the clipboard; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictRead:
		return fmt.Sprintf("%s %s reads the clipboard (%s) — whatever the user copied elsewhere becomes visible to the page; signal only: a paste button may be the legitimate reason; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWrite:
		return fmt.Sprintf("%s %s writes to the clipboard (%s) with no cookie/location source in the same call — inventoried beside the sensitive-source shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses the legacy execCommand copy path (%s) — inventoried beside the async clipboard shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories clipboard API shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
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

// Member patterns require a real global reference: an
// optional global-object qualifier (window., globalThis.
// or self., repeatable as in window.window.), checked
// with boundaryBefore so no identifier character or dot
// precedes it — $navigator, x.navigator,
// x.globalThis.navigator and mydocument lookalikes stay
// inert. The boundary character is not consumed by the
// match, so a nested call directly after '(' still
// counts. Bracket access and optional chaining are
// normalised by lexJS before this.
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)*`

// callSuffix is a direct call, a .call/.apply
// indirection, or an immediately-invoked .bind: all
// three run the method, and the argument list that
// matters ends at the final '('.
const callSuffix = `(?:\s*\.\s*(?:call|apply)\s*\(|\s*\.\s*bind\s*\([^()]*\)\s*\(|\s*\()`

// literalExpr is a string literal, a '+' concatenation,
// or a template literal with literal interpolations
// (adjacent placeholders after lexing).
const literalExpr = "(\x01[0-9]+\x02(?:\\s*\\+?\\s*\x01[0-9]+\x02)*)"

const identPat = `[A-Za-z_$][A-Za-z0-9_$]*`

var (
	clipboardReadRe  = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read)` + callSuffix)
	clipboardWriteRe = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*write` + callSuffix)
	writeTextRe      = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*writeText` + callSuffix)
	// The .ident alternative is a bracketed literal
	// after lexing: ['copy'] normalises to .copy, so
	// the spread/apply array forms arrive that way.
	execCopyRe       = regexp.MustCompile(globalQualifier + `document\s*\.\s*execCommand(?:\s*\.\s*bind\s*\([^()]*\))?\s*\(\s*(?:\.\.\.\s*\[?\s*)?\(?\s*(?:` + literalExpr + `|\.([A-Za-z]+))\s*\)?`)
	execCallRe       = regexp.MustCompile(globalQualifier + `document\s*\.\s*execCommand\s*\.\s*(?:call|apply)\s*\(\s*[^,()]*,\s*\[?\s*\(?\s*(?:` + literalExpr + `|\.([A-Za-z]+))\s*\)?`)
	cookieSourceRe   = regexp.MustCompile(globalQualifier + `document\s*\.\s*cookie(?:[^\w$]|$)`)
	locationSourceRe = regexp.MustCompile(globalQualifier + `(?:document\s*\.\s*(?:location|URL|documentURI)(?:[^\w$]|$)|location\s*\.\s*(?:href|origin|search|hash|pathname)(?:[^\w$]|$)|location(?:[^\w$]|$))`)

	// Alias bindings (wave 44): a variable bound to
	// navigator, to navigator.clipboard, to a bound
	// clipboard method, or to a cookie/location value
	// is the same shape at its use sites. Like the
	// sibling guards this is snippet-local and does
	// not model reassignment or scope.
	navAliasRe          = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\b`)
	clipAliasRe         = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\b`)
	clipDestructureRe   = regexp.MustCompile(`\{[^{}]*\bclipboard\s*(?::\s*(` + identPat + `))?[^{}]*\}\s*=\s*` + globalQualifier + `navigator\b`)
	boundMethodRe       = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read|writeText|write)\s*\.\s*bind\s*\(`)
	methodAliasRe       = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read|writeText|write)\b`)
	cookieAliasRe       = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `document\s*\.\s*cookie\b`)
	cookieDestructureRe = regexp.MustCompile(`\{[^{}]*\bcookie\s*(?::\s*(` + identPat + `))?[^{}]*\}\s*=\s*` + globalQualifier + `document\b`)
	locationAliasRe     = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `(?:document\s*\.\s*(?:location|URL|documentURI)|location(?:\s*\.\s*(?:href|origin|search|hash|pathname))?)\b`)
)

// boundaryBefore reports whether a match at i is not
// glued to a preceding identifier character or dot, so
// lookalike identifiers and member expressions stay
// inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// scan inventories one body: executable snippets only,
// lexed so quoted/commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet) {
			continue
		}
		code, literals := lexJS(snippet)
		scanCode(code, literals, add)
	}
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no clipboard/execCommand fragment, no unicode or
// hex escape and no literal concatenation cannot contain
// a listed shape (escape- and concat-spelled keywords
// carry one of those markers), so large benign bodies
// skip the lexer entirely.
func snippetMayMatch(snippet string) bool {
	if strings.Contains(snippet, "lipboard") ||
		strings.Contains(snippet, "xecCommand") ||
		strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, `\x`) ||
		strings.Contains(snippet, "${") {
		return true
	}
	return strings.Contains(snippet, "+") &&
		strings.ContainsAny(snippet, "'\"`")
}

func scanCode(code string, literals []string, add func(verdict string, loud bool, shape string)) {
	aliases := collectAliases(code)
	for _, m := range clipboardReadRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			add(VerdictRead, false, "clipboard:"+code[m[2]:m[3]])
		}
	}
	// Sensitive-source positions and bracket matching are
	// computed once over the whole snippet, so checking
	// each write call's argument list stays linear even
	// for thousands of nested/unterminated calls (a
	// per-call rescan of its argument text is quadratic).
	// A variable bound to document.cookie / a location
	// value counts as that source at its use sites.
	cookieAt := sourceStarts(cookieSourceRe, code)
	for _, name := range aliases.cookie {
		cookieAt = append(cookieAt, identStarts(code, name)...)
	}
	sort.Ints(cookieAt)
	locationAt := locationStarts(code)
	for _, name := range aliases.location {
		locationAt = append(locationAt, identStarts(code, name)...)
	}
	sort.Ints(locationAt)
	closes := matchingCloses(code)
	classify := func(open int, writeShape string) {
		// Inspect exactly this call's argument list,
		// balanced over nesting (literals are
		// placeholders, so a semicolon or paren inside
		// a string cannot truncate it), so a cookie
		// read in the next statement is not blamed on
		// this write and a long argument cannot hide
		// the source: a source starting after '(' and
		// before the matching close belongs to this
		// call; one at or after the close belongs to
		// the next statement.
		close := len(code)
		if c, ok := closes[open]; ok {
			close = c
		}
		switch {
		case sourceWithin(cookieAt, open, close):
			add(VerdictWriteSensitiveSource, true,
				writeShape+":cookie-source")
		case sourceWithin(locationAt, open, close):
			// Copy-link buttons write location.href by
			// design (audit 2026-12-14): quiet inventory,
			// cookie source stays loud.
			add(VerdictWrite, false, writeShape+":location-source")
		default:
			add(VerdictWrite, false, writeShape)
		}
	}
	emitMethod := func(method string, open int) {
		switch method {
		case "read", "readText":
			add(VerdictRead, false, "clipboard:"+method)
		case "write", "writeText":
			classify(open, "clipboard:"+method)
		}
	}
	for _, m := range clipboardWriteRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			classify(m[1]-1, "clipboard:write")
		}
	}
	for _, m := range writeTextRe.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			classify(m[1]-1, "clipboard:writeText")
		}
	}
	// Alias use sites: nav.clipboard.method(, cb.method(,
	// a bound method called directly, and an unbound
	// method alias invoked via .call/.apply (a bare
	// unbound call throws in browsers, so it is not
	// counted).
	for _, name := range aliases.nav {
		re := regexp.MustCompile(regexp.QuoteMeta(name) +
			`\s*\.\s*clipboard\s*\.\s*(readText|read|writeText|write)` + callSuffix)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]], m[1]-1)
			}
		}
	}
	for _, name := range aliases.clip {
		re := regexp.MustCompile(regexp.QuoteMeta(name) +
			`\s*\.\s*(readText|read|writeText|write)` + callSuffix)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]], m[1]-1)
			}
		}
	}
	for name, method := range aliases.bound {
		re := regexp.MustCompile(regexp.QuoteMeta(name) + `\s*\(`)
		for _, m := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(method, m[1]-1)
			}
		}
	}
	for name, method := range aliases.method {
		re := regexp.MustCompile(regexp.QuoteMeta(name) +
			`\s*\.\s*(?:call|apply)\s*\(`)
		for _, m := range re.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(method, m[1]-1)
			}
		}
	}
	for _, re := range []*regexp.Regexp{execCopyRe, execCallRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			// execCommand command names are ASCII
			// case-insensitive; the argument must be the
			// literal itself (or a literal concatenation),
			// in any quote form.
			command := ""
			if m[2] >= 0 {
				command = literalConcat(literals, code[m[2]:m[3]])
			} else if m[4] >= 0 {
				command = code[m[4]:m[5]]
			}
			if boundaryBefore(code, m[0]) && strings.EqualFold(command, "copy") {
				add(VerdictExecCommandCopy, false, "execCommand:copy")
			}
		}
	}
}

type aliasSets struct {
	nav, clip, cookie, location []string
	bound, method               map[string]string
}

// collectAliases finds snippet-local bindings of the
// shapes above. A binding whose right-hand side
// continues into a member/call (cb = navigator.clipboard
// .writeText, c = document.cookie.length) binds that
// member, not the object/value, and is rejected here
// (method bindings are collected separately).
func collectAliases(code string) aliasSets {
	out := aliasSets{bound: map[string]string{}, method: map[string]string{}}
	seen := map[string]bool{}
	addName := func(dst *[]string, kind, name string) {
		// Cap tracked aliases per kind so a body with
		// thousands of bindings cannot force a
		// per-alias rescan of the whole snippet.
		if name == "" || len(*dst) >= 64 || seen[kind+"\x00"+name] {
			return
		}
		switch name {
		case "navigator", "window", "globalThis", "self", "document", "location":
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
	collect(navAliasRe, &out.nav, "nav")
	collect(clipAliasRe, &out.clip, "clip")
	collect(cookieAliasRe, &out.cookie, "cookie")
	collect(locationAliasRe, &out.location, "location")
	// Destructured bindings: {clipboard} / {clipboard: cb}
	// from navigator, {cookie} / {cookie: c} from document.
	for _, m := range clipDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
			continue
		}
		name := "clipboard"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		addName(&out.clip, "clip", name)
	}
	for _, m := range cookieDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
			continue
		}
		name := "cookie"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		addName(&out.cookie, "cookie", name)
	}
	for _, m := range boundMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			if len(out.bound) < 64 {
				out.bound[code[m[2]:m[3]]] = code[m[4]:m[5]]
			}
		}
	}
	for _, m := range methodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		// A following '(' binds the call result; a
		// following member other than .bind binds
		// that member (e.g. .length).
		rest := strings.TrimSpace(code[m[1]:])
		if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") ||
			(strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, ".bind")) {
			continue
		}
		if len(out.method) < 64 {
			out.method[code[m[2]:m[3]]] = code[m[4]:m[5]]
		}
	}
	return out
}

// memberOrCallAfter reports whether the expression at
// end continues into a member access or call.
func memberOrCallAfter(code string, end int) bool {
	rest := strings.TrimSpace(code[end:])
	return strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") ||
		strings.HasPrefix(rest, "(")
}

// identStarts returns the offsets of bare uses of name:
// not glued to a preceding identifier/dot, not an
// object-literal key, and not an assignment target.
func identStarts(code, name string) []int {
	re := regexp.MustCompile(regexp.QuoteMeta(name) + `\b`)
	var starts []int
	for _, m := range re.FindAllStringIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isObjectKey(code, m[0], m[1]) {
			continue
		}
		rest := strings.TrimSpace(code[m[1]:])
		if strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") &&
			!strings.HasPrefix(rest, "=>") {
			continue
		}
		starts = append(starts, m[0])
	}
	return starts
}

// sourceStarts returns the sorted start offsets of every
// boundary-clean match of re in code.
func sourceStarts(re *regexp.Regexp, code string) []int {
	var starts []int
	for _, m := range re.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			starts = append(starts, m[0])
		}
	}
	return starts
}

// locationStarts is sourceStarts for the location
// source, minus object-literal keys: in
// writeText({location: 1}) the bare word is a key, not
// the page location, while {location} shorthand and a
// ternary a ? location : b are real location values.
func locationStarts(code string) []int {
	var starts []int
	for _, m := range locationSourceRe.FindAllStringIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		// The bare-location alternative consumes one
		// trailing non-identifier byte (often the ':'
		// itself), so trim it before comparing.
		word := strings.TrimRight(code[m[0]:m[1]], " \t\n\r:;,)}]")
		if word == "location" && isObjectKey(code, m[0], m[1]) {
			continue
		}
		starts = append(starts, m[0])
	}
	return starts
}

// isObjectKey reports whether the word at [start,end)
// sits in object-key position: preceded (ignoring
// spaces) by '{' or ',' and followed by ':'.
func isObjectKey(code string, start, end int) bool {
	i := start - 1
	for i >= 0 && (code[i] == ' ' || code[i] == '\t') {
		i--
	}
	if i < 0 || code[i] != '{' && code[i] != ',' {
		return false
	}
	j := end
	for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
		j++
	}
	// The match may already have consumed the ':'.
	return end > start && code[end-1] == ':' ||
		j < len(code) && code[j] == ':'
}

// sourceWithin reports whether a source match starts in
// (open, close).
func sourceWithin(starts []int, open, close int) bool {
	i := sort.Search(len(starts), func(i int) bool { return starts[i] > open })
	return i < len(starts) && starts[i] < close
}

// matchingCloses maps each opening bracket offset to its
// matching closing bracket offset in one stack pass;
// unterminated openers are absent (their argument list
// runs to the end). Bracket types are not distinguished,
// matching the previous depth-counting semantics.
func matchingCloses(code string) map[int]int {
	closes := map[int]int{}
	var stack []int
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			stack = append(stack, i)
		case ')', ']', '}':
			if len(stack) > 0 {
				closes[stack[len(stack)-1]] = i
				stack = stack[:len(stack)-1]
			}
		}
	}
	return closes
}

// literalConcat decodes a placeholder or placeholder
// concatenation capture to its literal value.
func literalConcat(literals []string, capture string) string {
	var value strings.Builder
	for _, idx := range placeholderIdxRe.FindAllStringSubmatch(capture, -1) {
		value.WriteString(literalValue(literals, idx[1]))
	}
	return value.String()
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

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
		// Percent-decoded control/format characters in
		// a segment must not inject lines into a detail
		// or split one page into two templates.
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
