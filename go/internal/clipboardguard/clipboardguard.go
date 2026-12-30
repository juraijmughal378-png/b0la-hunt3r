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
	"unicode/utf8"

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
	ids := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		ids = append(ids, normalizeLabel(id))
	}
	ids = dedupeReview(ids)
	shapes := make([]string, 0, len(e.Shapes))
	for _, shape := range e.Shapes {
		shapes = append(shapes, scrubShapeReview(shape))
	}
	shapes = dedupeReview(shapes)
	method, template := normalizeMethod(e.Method), scrubTemplateReview(e.Template)
	hits, statuses := clampHitsReview(e.Hits), cleanStatusesReview(e.Statuses)
	idsJoined, shapesJoined := strings.Join(ids, ", "), strings.Join(shapes, ", ")
	switch e.Verdict {
	case VerdictWriteSensitiveSource:
		return fmt.Sprintf("%s %s writes a cookie/location-sourced value to the clipboard (%s) — the user's next paste anywhere can leak it; signal only: it may be a user-clicked copy button; fix if confirmed: never place cookie strings or token-bearing URLs on the clipboard; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictRead:
		return fmt.Sprintf("%s %s reads the clipboard (%s) — whatever the user copied elsewhere becomes visible to the page; signal only: a paste button may be the legitimate reason; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictWrite:
		return fmt.Sprintf("%s %s writes to the clipboard (%s) with no cookie/location source in the same call — inventoried beside the sensitive-source shape; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictExecCommandCopy:
		return fmt.Sprintf("%s %s uses the legacy execCommand copy path (%s) — inventoried beside the async clipboard shapes; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged clipboard signal (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	}
}

// Analyze inventories clipboard API shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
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
		template := templateOfURL(page)
		// Hoisted out of add: a body with thousands of
		// hits must not re-normalise the method/label or
		// rebuild the group key per hit.
		method := normalizeMethod(ex.Method)
		label := normalizeLabel(ex.IdentityLabel)
		origin := originKeyReview(ex.URL)
		keyPrefix := origin + "\x00" + method + "\x00" + template + "\x00"
		byVerdict := map[string]*agg{}
		add := func(verdict string, loud bool, shape string) {
			g, ok := byVerdict[verdict]
			if !ok {
				key := keyPrefix + verdict
				g, ok = groups[key]
				if ok {
					byVerdict[verdict] = g
				}
			}
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     origin,
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[keyPrefix+verdict] = g
				byVerdict[verdict] = g
			}
			g.entry.Hits++
			if label != "" {
				g.identities[label] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rows = append(rows, row{g.entry, g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// Member patterns require a real global reference: an
// optional global-object qualifier (window., globalThis.,
// self., top., parent., frames., opener. or frames[N].,
// repeatable as in window.window. — frame spellings
// reach a same-origin frame's global), checked
// with boundaryBefore so no identifier character or dot
// precedes it — $navigator, x.navigator,
// x.globalThis.navigator and mydocument lookalikes stay
// inert. The boundary character is not consumed by the
// match, so a nested call directly after '(' still
// counts. Bracket access and optional chaining are
// normalised by lexJS before this.
const globalQualifier = `(?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*|(?:window|globalThis|self|top|parent|frames|opener)\s*\.\s*|frames\s*\[\s*[0-9]+\s*\]\s*\.\s*)*`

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

// Member-pattern matches can only start at a
// global-qualifier word or at the
// navigator/document/location keyword itself, so
// scanCode tries a manual parse only at those candidate
// starts (found with strings.Index) instead of running
// a regexp NFA over every byte of a 256KiB body — or
// paying a regexp call per candidate. The parsers below
// accept exactly the shapes the original patterns did:
//
//	qual navigator.clipboard.(readText|read|write|writeText)callSuffix
//	qual document.execCommand(bind(...))?(literal)
//	qual document.execCommand.(call|apply)(this, literal)
//	qual document.cookie / location sources with a
//	non-identifier trailing character
//
// where qual is the globalQualifier pattern above,
// repeated. Candidate iteration replicates FindAll's
// leftmost, non-overlapping consumption exactly (see
// forEachCandidateMatch). Differential tests pin the
// parsers against the original regexps.
var (
	// Destructured alias bindings (wave 44): a variable
	// bound to navigator.clipboard or document.cookie
	// by destructuring is the same shape at its use
	// sites. Simple `name = ...` bindings are parsed
	// manually in collectAliases (the leading-ident
	// regexes were quadratic on huge identifiers).
	clipDestructureRe   = regexp.MustCompile(`\{[^{}]*\bclipboard\s*(?::\s*(` + identPat + `))?[^{}]*\}\s*=\s*` + globalQualifier + `navigator\b`)
	cookieDestructureRe = regexp.MustCompile(`\{[^{}]*\bcookie\s*(?::\s*(` + identPat + `))?[^{}]*\}\s*=\s*` + globalQualifier + `document\b`)
)

// keywordStarts returns the sorted offsets of every
// occurrence of any of words in code.
func keywordStarts(code string, words ...string) []int {
	var starts []int
	for _, word := range words {
		for i := 0; ; {
			j := strings.Index(code[i:], word)
			if j < 0 {
				break
			}
			starts = append(starts, i+j)
			i += j + 1
		}
	}
	sort.Ints(starts)
	return starts
}

// forEachCandidateMatch calls fn for every match parse
// finds at a candidate start, replicating a FindAll
// scan: a failed candidate advances to the next
// candidate (a match cannot start anywhere else), a
// successful match — counted or not by fn — consumes
// up to its end.
func forEachCandidateMatch(code string, starts []int,
	parse func(start int) (end int, ok bool), fn func(start, end int)) {
	next := 0
	for _, start := range starts {
		if start < next {
			continue
		}
		end, ok := parse(start)
		if !ok {
			continue
		}
		next = end
		fn(start, end)
	}
}

// matchMemberPrefix parses qual + keyword + '.' at
// start, returning the index just past the dot.
func matchMemberPrefix(code string, start int, keyword string) (int, bool) {
	i := parseGlobalQualifier(code, start)
	if !strings.HasPrefix(code[i:], keyword) {
		return 0, false
	}
	i = skipRegexSpace(code, i+len(keyword))
	if i >= len(code) || code[i] != '.' {
		return 0, false
	}
	return skipRegexSpace(code, i+1), true
}

// matchClipboardCall parses a direct
// navigator.clipboard method call at start, restricted
// to the given methods (each pattern the scan replaces
// had its own method set and its own consumption).
func matchClipboardCall(code string, start int, methods []string) (string, int, bool) {
	i, ok := matchMemberPrefix(code, start, "navigator")
	if !ok || !strings.HasPrefix(code[i:], "clipboard") {
		return "", 0, false
	}
	i = skipRegexSpace(code, i+len("clipboard"))
	if i >= len(code) || code[i] != '.' {
		return "", 0, false
	}
	i = skipRegexSpace(code, i+1)
	for _, method := range methods {
		if strings.HasPrefix(code[i:], method) {
			if end, ok := parseCallSuffix(code, i+len(method)); ok {
				return method, end, true
			}
		}
	}
	return "", 0, false
}

// matchExecCommand parses a document.execCommand copy
// shape at start: the direct/bind form (call=false) or
// the .call/.apply form (call=true). It returns the
// command capture — a literal placeholder expression
// (isLiteral) or a bracketed-literal identifier.
func matchExecCommand(code string, start int, call bool) (string, bool, int, bool) {
	i, ok := matchMemberPrefix(code, start, "document")
	if !ok || !strings.HasPrefix(code[i:], "execCommand") {
		return "", false, 0, false
	}
	i += len("execCommand")
	if call {
		j := skipRegexSpace(code, i)
		if j >= len(code) || code[j] != '.' {
			return "", false, 0, false
		}
		j = skipRegexSpace(code, j+1)
		verb := ""
		for _, candidate := range []string{"call", "apply"} {
			if strings.HasPrefix(code[j:], candidate) {
				verb = candidate
				break
			}
		}
		if verb == "" {
			return "", false, 0, false
		}
		j = skipRegexSpace(code, j+len(verb))
		if j >= len(code) || code[j] != '(' {
			return "", false, 0, false
		}
		// [^,()]* then ',': the first of ,() must be
		// the comma.
		j++
		for j < len(code) && code[j] != ',' && code[j] != '(' && code[j] != ')' {
			j++
		}
		if j >= len(code) || code[j] != ',' {
			return "", false, 0, false
		}
		j = skipRegexSpace(code, j+1)
		if j < len(code) && code[j] == '[' {
			j = skipRegexSpace(code, j+1)
		}
		if j < len(code) && code[j] == '(' {
			j++
		}
		return matchExecArg(code, skipRegexSpace(code, j))
	}
	j := skipRegexSpace(code, i)
	if j < len(code) && code[j] == '.' {
		// Optional .bind(...) group: present only if
		// the whole group parses, and then a call
		// must follow.
		k := skipRegexSpace(code, j+1)
		if !strings.HasPrefix(code[k:], "bind") {
			return "", false, 0, false
		}
		k = skipRegexSpace(code, k+len("bind"))
		if k >= len(code) || code[k] != '(' {
			return "", false, 0, false
		}
		k++
		for k < len(code) && code[k] != '(' && code[k] != ')' {
			k++
		}
		if k >= len(code) || code[k] != ')' {
			return "", false, 0, false
		}
		j = skipRegexSpace(code, k+1)
	}
	if j >= len(code) || code[j] != '(' {
		return "", false, 0, false
	}
	j = skipRegexSpace(code, j+1)
	if strings.HasPrefix(code[j:], "...") {
		j = skipRegexSpace(code, j+3)
		if j < len(code) && code[j] == '[' {
			j = skipRegexSpace(code, j+1)
		}
	}
	if j < len(code) && code[j] == '(' {
		j++
	}
	return matchExecArg(code, skipRegexSpace(code, j))
}

// matchExecArg parses the command argument at i: a
// literal placeholder expression or a .ident bracketed
// literal, then optional space and an optional ')'.
func matchExecArg(code string, i int) (string, bool, int, bool) {
	var capture string
	isLiteral := false
	if end, ok := matchLiteralExpr(code, i); ok {
		capture, isLiteral, i = code[i:end], true, end
	} else if i < len(code) && code[i] == '.' {
		j := i + 1
		for j < len(code) && (code[j] >= 'a' && code[j] <= 'z' ||
			code[j] >= 'A' && code[j] <= 'Z') {
			j++
		}
		if j == i+1 {
			return "", false, 0, false
		}
		capture, i = code[i+1:j], j
	} else {
		return "", false, 0, false
	}
	i = skipRegexSpace(code, i)
	if i < len(code) && code[i] == ')' {
		i++
	}
	return capture, isLiteral, i, true
}

// matchLiteralExpr parses the literalExpr pattern at i:
// a placeholder, then any number of optional-space /
// optional-'+' / placeholder repetitions.
func matchLiteralExpr(code string, i int) (int, bool) {
	end, ok := matchPlaceholder(code, i)
	if !ok {
		return 0, false
	}
	for {
		j := skipRegexSpace(code, end)
		if j < len(code) && code[j] == '+' {
			j = skipRegexSpace(code, j+1)
		}
		next, ok := matchPlaceholder(code, j)
		if !ok {
			return end, true
		}
		end = next
	}
}

// matchPlaceholder parses \x01[0-9]+\x02 at i.
func matchPlaceholder(code string, i int) (int, bool) {
	if i >= len(code) || code[i] != '\x01' {
		return 0, false
	}
	j := i + 1
	for j < len(code) && code[j] >= '0' && code[j] <= '9' {
		j++
	}
	if j == i+1 || j >= len(code) || code[j] != '\x02' {
		return 0, false
	}
	return j + 1, true
}

// matchTrailingSource applies the (?:[^\w$]|$) tail at
// i: end of code, or one non-identifier rune consumed.
func matchTrailingSource(code string, i int) (int, bool) {
	if i >= len(code) {
		return i, true
	}
	if isIdentByte(code[i]) {
		return 0, false
	}
	_, size := utf8.DecodeRuneInString(code[i:])
	return i + size, true
}

// matchCookieSource parses qual document.cookie with
// its trailing-character rule at start.
func matchCookieSource(code string, start int) (int, bool) {
	i, ok := matchMemberPrefix(code, start, "document")
	if !ok || !strings.HasPrefix(code[i:], "cookie") {
		return 0, false
	}
	return matchTrailingSource(code, i+len("cookie"))
}

// matchLocationSource parses the location-source
// alternatives at start, in pattern order, including
// the bare-location fallback when a property spelling
// fails its trailing-character rule
// (location.hrefx matches as bare location + '.').
func matchLocationSource(code string, start int) (int, bool) {
	i := parseGlobalQualifier(code, start)
	if strings.HasPrefix(code[i:], "document") {
		j := skipRegexSpace(code, i+len("document"))
		if j < len(code) && code[j] == '.' {
			j = skipRegexSpace(code, j+1)
			for _, word := range []string{"location", "URL", "documentURI"} {
				if strings.HasPrefix(code[j:], word) {
					return matchTrailingSource(code, j+len(word))
				}
			}
		}
		return 0, false
	}
	if !strings.HasPrefix(code[i:], "location") {
		return 0, false
	}
	locEnd := i + len("location")
	if j := skipRegexSpace(code, locEnd); j < len(code) && code[j] == '.' {
		prop := skipRegexSpace(code, j+1)
		for _, word := range []string{"href", "origin", "search", "hash", "pathname"} {
			if strings.HasPrefix(code[prop:], word) {
				if end, ok := matchTrailingSource(code, prop+len(word)); ok {
					return end, true
				}
				break // fall through to the bare alternative
			}
		}
	}
	return matchTrailingSource(code, locEnd)
}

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
		code, literals = review30NormalizeAll(code, literals)
		code = h29bNormalizeReflectGet(code, literals)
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
		strings.Contains(snippet, "xecCommand") {
		return true
	}
	// One pass over the remaining marker bytes instead
	// of a full Contains scan per marker.
	plus := false
	for i := 0; i < len(snippet); {
		j := strings.IndexAny(snippet[i:], "\\$+")
		if j < 0 {
			break
		}
		i += j
		switch snippet[i] {
		case '\\':
			if i+1 < len(snippet) && (snippet[i+1] == 'u' || snippet[i+1] == 'x') {
				return true
			}
		case '$':
			if i+1 < len(snippet) && snippet[i+1] == '{' {
				return true
			}
		case '+':
			plus = true
		}
		i++
	}
	return plus && strings.ContainsAny(snippet, "'\"`")
}

func scanCode(code string, literals []string, add func(verdict string, loud bool, shape string)) {
	aliases := collectAliases(code)
	// Write calls are collected first and classified
	// after: the sensitive-source positions and bracket
	// matching are only computed when a write exists,
	// and then once over the whole snippet, so checking
	// each write call's argument list stays linear even
	// for thousands of nested/unterminated calls (a
	// per-call rescan of its argument text is quadratic).
	type writeCall struct {
		open  int
		shape string
	}
	var writes []writeCall
	emitMethod := func(method string, open int) {
		switch method {
		case "read":
			add(VerdictRead, false, "clipboard:read")
		case "readText":
			add(VerdictRead, false, "clipboard:readText")
		case "write":
			writes = append(writes, writeCall{open, "clipboard:write"})
		case "writeText":
			writes = append(writes, writeCall{open, "clipboard:writeText"})
		}
	}
	if strings.Contains(code, "clipboard") {
		starts := keywordStarts(code, "window", "globalThis", "self", "top", "parent", "frames", "opener", "navigator")
		// Each method set is its own pass with its own
		// consumption, as the separate patterns were.
		for _, methods := range [][]string{
			{"readText", "read"}, {"write"}, {"writeText"},
		} {
			method := ""
			forEachCandidateMatch(code, starts, func(start int) (int, bool) {
				var end int
				var ok bool
				method, end, ok = matchClipboardCall(code, start, methods)
				return end, ok
			}, func(start, end int) {
				if boundaryBefore(code, start) {
					emitMethod(method, end-1)
				}
			})
		}
	}
	// Alias use sites: nav.clipboard.method(, cb.method(,
	// a bound method called directly, and an unbound
	// method alias invoked via .call/.apply (a bare
	// unbound call throws in browsers, so it is not
	// counted). Parsed manually per name occurrence:
	// compiling a regexp per alias and rescanning the
	// snippet for each was the dominant cost on
	// alias-heavy bodies.
	for _, name := range aliases.nav {
		forEachNameUse(code, name, func(end int) (int, string, bool) {
			i := skipRegexSpace(code, end)
			if i >= len(code) || code[i] != '.' {
				return 0, "", false
			}
			i = skipRegexSpace(code, i+1)
			if !strings.HasPrefix(code[i:], "clipboard") {
				return 0, "", false
			}
			i = skipRegexSpace(code, i+len("clipboard"))
			if i >= len(code) || code[i] != '.' {
				return 0, "", false
			}
			method, matchEnd, ok := parseMethodCall(code, skipRegexSpace(code, i+1))
			return matchEnd, method, ok
		}, func(matchEnd int, method string) {
			emitMethod(method, matchEnd-1)
		})
	}
	for _, name := range aliases.clip {
		forEachNameUse(code, name, func(end int) (int, string, bool) {
			i := skipRegexSpace(code, end)
			if i >= len(code) || code[i] != '.' {
				return 0, "", false
			}
			method, matchEnd, ok := parseMethodCall(code, skipRegexSpace(code, i+1))
			return matchEnd, method, ok
		}, func(matchEnd int, method string) {
			emitMethod(method, matchEnd-1)
		})
	}
	for name, method := range aliases.bound {
		forEachNameUse(code, name, func(end int) (int, string, bool) {
			i := skipRegexSpace(code, end)
			if i < len(code) && code[i] == '(' {
				return i + 1, method, true
			}
			return 0, "", false
		}, func(matchEnd int, method string) {
			emitMethod(method, matchEnd-1)
		})
	}
	for name, method := range aliases.method {
		forEachNameUse(code, name, func(end int) (int, string, bool) {
			i := skipRegexSpace(code, end)
			if i >= len(code) || code[i] != '.' {
				return 0, "", false
			}
			i = skipRegexSpace(code, i+1)
			for _, verb := range []string{"call", "apply"} {
				if strings.HasPrefix(code[i:], verb) {
					j := skipRegexSpace(code, i+len(verb))
					if j < len(code) && code[j] == '(' {
						return j + 1, method, true
					}
					return 0, "", false
				}
			}
			return 0, "", false
		}, func(matchEnd int, method string) {
			emitMethod(method, matchEnd-1)
		})
	}
	if strings.Contains(code, "execCommand") {
		starts := keywordStarts(code, "window", "globalThis", "self", "top", "parent", "frames", "opener", "document")
		for _, call := range []bool{false, true} {
			capture, isLiteral := "", false
			forEachCandidateMatch(code, starts, func(start int) (int, bool) {
				var end int
				var ok bool
				capture, isLiteral, end, ok = matchExecCommand(code, start, call)
				return end, ok
			}, func(start, end int) {
				// execCommand command names are ASCII
				// case-insensitive; the argument must be the
				// literal itself (or a literal concatenation),
				// in any quote form.
				command := capture
				if isLiteral {
					command = literalConcat(literals, capture)
				}
				if boundaryBefore(code, start) && strings.EqualFold(command, "copy") {
					add(VerdictExecCommandCopy, false, "execCommand:copy")
				}
			})
		}
	}
	if len(writes) == 0 {
		return
	}
	// A variable bound to document.cookie / a location
	// value counts as that source at its use sites.
	var cookieAt []int
	if strings.Contains(code, "cookie") {
		cookieAt = sourceStarts(code,
			keywordStarts(code, "window", "globalThis", "self", "top", "parent", "frames", "opener", "document"),
			func(start int) (int, bool) { return matchCookieSource(code, start) })
	}
	for _, name := range aliases.cookie {
		cookieAt = append(cookieAt, identStarts(code, name)...)
	}
	sort.Ints(cookieAt)
	var locationAt []int
	if strings.Contains(code, "location") || strings.Contains(code, "URL") ||
		strings.Contains(code, "documentURI") {
		locationAt = locationStarts(code,
			keywordStarts(code, "window", "globalThis", "self", "top", "parent", "frames", "opener", "document", "location"))
	}
	for _, name := range aliases.location {
		locationAt = append(locationAt, identStarts(code, name)...)
	}
	sort.Ints(locationAt)
	opens := make([]int, len(writes))
	for i, w := range writes {
		opens[i] = w.open
	}
	closes := matchingCloses(code, opens)
	for _, w := range writes {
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
		if c, ok := closes[w.open]; ok {
			close = c
		}
		switch {
		case sourceWithin(cookieAt, w.open, close):
			add(VerdictWriteSensitiveSource, true,
				w.shape+":cookie-source")
		case sourceWithin(locationAt, w.open, close):
			// Copy-link buttons write location.href by
			// design (audit 2026-12-14): quiet inventory,
			// cookie source stays loud.
			add(VerdictWrite, false, w.shape+":location-source")
		default:
			add(VerdictWrite, false, w.shape)
		}
	}
}

// forEachNameUse calls fn for every boundary-clean use
// of name whose suffix parses, replicating a FindAll
// scan of `name + suffix`: a successful parse consumes
// to its end whether or not the boundary check passes,
// a failed parse advances one byte so overlapping
// occurrences are still tried.
func forEachNameUse(code, name string,
	parse func(end int) (matchEnd int, method string, ok bool),
	fn func(matchEnd int, method string)) {
	for next := 0; next < len(code); {
		j := strings.Index(code[next:], name)
		if j < 0 {
			return
		}
		start := next + j
		matchEnd, method, ok := parse(start + len(name))
		if !ok {
			next = start + 1
			continue
		}
		next = matchEnd
		if boundaryBefore(code, start) {
			fn(matchEnd, method)
		}
	}
}

// skipRegexSpace skips the regexp \s class [\t\n\f\r ].
func skipRegexSpace(code string, i int) int {
	for i < len(code) {
		switch code[i] {
		case ' ', '\t', '\n', '\f', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// parseMethodCall parses `(readText|read|writeText|write)`
// followed by a call suffix at i, in the pattern's
// alternation order.
func parseMethodCall(code string, i int) (string, int, bool) {
	for _, method := range []string{"readText", "read", "writeText", "write"} {
		if strings.HasPrefix(code[i:], method) {
			if end, ok := parseCallSuffix(code, i+len(method)); ok {
				return method, end, true
			}
		}
	}
	return "", 0, false
}

// parseCallSuffix parses the callSuffix pattern at i: a
// direct call, a .call/.apply indirection, or an
// immediately-invoked .bind. The returned end is just
// past the final '('.
func parseCallSuffix(code string, i int) (int, bool) {
	i = skipRegexSpace(code, i)
	if i < len(code) && code[i] == '(' {
		return i + 1, true
	}
	if i >= len(code) || code[i] != '.' {
		return 0, false
	}
	i = skipRegexSpace(code, i+1)
	for _, verb := range []string{"call", "apply"} {
		if strings.HasPrefix(code[i:], verb) {
			j := skipRegexSpace(code, i+len(verb))
			if j < len(code) && code[j] == '(' {
				return j + 1, true
			}
			return 0, false
		}
	}
	if strings.HasPrefix(code[i:], "bind") {
		j := skipRegexSpace(code, i+len("bind"))
		if j >= len(code) || code[j] != '(' {
			return 0, false
		}
		// [^()]* then ')': the first bracket must close.
		k := j + 1
		for k < len(code) && code[k] != '(' && code[k] != ')' {
			k++
		}
		if k >= len(code) || code[k] != ')' {
			return 0, false
		}
		k = skipRegexSpace(code, k+1)
		if k < len(code) && code[k] == '(' {
			return k + 1, true
		}
	}
	return 0, false
}

type aliasSets struct {
	nav, clip, cookie, location []string
	bound, method               map[string]string
}

// collectAliases finds snippet-local bindings: a
// variable bound to navigator, to navigator.clipboard,
// to a bound clipboard method, or to a cookie/location
// value is the same shape at its use sites. Like the
// sibling guards this is snippet-local and does not
// model reassignment or scope. A binding whose
// right-hand side continues into a member/call
// (cb = navigator.clipboard.writeText,
// c = document.cookie.length) binds that member, not
// the object/value, and is rejected here (method
// bindings are collected separately).
//
// Simple `name = ...` bindings are parsed by scanning
// '=' signs and reading the name backwards and the
// right-hand side forwards. The previous regexes led
// with an identifier pattern, which made the NFA try
// every position of a huge identifier — quadratic in
// practice on a 200KiB ident (measured ~340ms for one
// body). The parse below accepts exactly the bindings
// those patterns did, including their rejection checks.
func collectAliases(code string) aliasSets {
	out := aliasSets{bound: map[string]string{}, method: map[string]string{}}
	seen := map[[2]string]bool{}
	addName := func(dst *[]string, kind, name string) {
		// Cap tracked aliases per kind so a body with
		// thousands of bindings cannot force a
		// per-alias rescan of the whole snippet.
		if name == "" || len(*dst) >= 64 || seen[[2]string{kind, name}] {
			return
		}
		switch name {
		case "navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "document", "location":
			return
		}
		seen[[2]string{kind, name}] = true
		*dst = append(*dst, name)
	}
	boundaryAfter := func(pos int) bool {
		return pos >= len(code) || !isIdentByte(code[pos])
	}
	wordAt := func(i int, word string) bool {
		return strings.HasPrefix(code[i:], word) && boundaryAfter(i+len(word))
	}
	for next := 0; next < len(code); {
		if len(out.nav) >= 64 && len(out.clip) >= 64 &&
			len(out.cookie) >= 64 && len(out.location) >= 64 &&
			len(out.bound) >= 64 && len(out.method) >= 64 {
			break // every kind capped: nothing can change
		}
		j := strings.IndexByte(code[next:], '=')
		if j < 0 {
			break
		}
		eq := next + j
		next = eq + 1
		// Name: identifier run ending before the '='
		// (only \s may intervene). The captured name
		// starts at the run's first letter/_/$, so
		// `1cb = navigator` captures cb, as the
		// pattern did, and the boundary check then
		// rejects it.
		i := eq
		for i > 0 && isRegexSpace(code[i-1]) {
			i--
		}
		runEnd := i
		for i > 0 && isIdentByte(code[i-1]) {
			i--
		}
		nameStart := i
		for nameStart < runEnd && code[nameStart] >= '0' && code[nameStart] <= '9' {
			nameStart++
		}
		if nameStart >= runEnd {
			continue
		}
		name := code[nameStart:runEnd]
		// Right-hand side: optional global qualifier,
		// then the keyword that decides the kind.
		rhs := parseGlobalQualifier(code, skipRegexSpace(code, eq+1))
		switch {
		case wordAt(rhs, "navigator"):
			navEnd := rhs + len("navigator")
			next = navEnd
			dot := skipRegexSpace(code, navEnd)
			if dot >= len(code) || code[dot] != '.' {
				if boundaryBefore(code, nameStart) &&
					!memberOrCallAfter(code, navEnd) {
					addName(&out.nav, "nav", name)
				}
				continue
			}
			clipAt := skipRegexSpace(code, dot+1)
			if !wordAt(clipAt, "clipboard") {
				continue // nav binding continues into a member
			}
			clipEnd := clipAt + len("clipboard")
			next = clipEnd
			dot = skipRegexSpace(code, clipEnd)
			if dot >= len(code) || code[dot] != '.' {
				if boundaryBefore(code, nameStart) &&
					!memberOrCallAfter(code, clipEnd) {
					addName(&out.clip, "clip", name)
				}
				continue
			}
			methodAt := skipRegexSpace(code, dot+1)
			method := ""
			for _, candidate := range []string{"readText", "read", "writeText", "write"} {
				if wordAt(methodAt, candidate) {
					method = candidate
					break
				}
			}
			if method == "" {
				continue // clip binding continues into a member
			}
			methodEnd := methodAt + len(method)
			next = methodEnd
			// Bound-method binding:
			// name = navigator.clipboard.method.bind(
			boundEnd := 0
			if dot = skipRegexSpace(code, methodEnd); dot < len(code) && code[dot] == '.' {
				bindAt := skipRegexSpace(code, dot+1)
				if strings.HasPrefix(code[bindAt:], "bind") {
					if open := skipRegexSpace(code, bindAt+len("bind")); open < len(code) && code[open] == '(' {
						boundEnd = open + 1
					}
				}
			}
			if boundEnd > 0 {
				next = boundEnd
				if boundaryBefore(code, nameStart) && len(out.bound) < 64 {
					out.bound[name] = method
				}
			}
			// Method binding: a following '(' binds the
			// call result; a following member other than
			// .bind binds that member (e.g. .length).
			if boundaryBefore(code, nameStart) {
				rest := code[firstNonSpace(code, methodEnd):]
				if !strings.HasPrefix(rest, "(") && !strings.HasPrefix(rest, "[") &&
					!(strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, ".bind")) &&
					len(out.method) < 64 {
					out.method[name] = method
				}
			}
		case wordAt(rhs, "document"):
			dot := skipRegexSpace(code, rhs+len("document"))
			if dot >= len(code) || code[dot] != '.' {
				continue
			}
			word := skipRegexSpace(code, dot+1)
			switch {
			case wordAt(word, "cookie"):
				end := word + len("cookie")
				next = end
				if boundaryBefore(code, nameStart) &&
					!memberOrCallAfter(code, end) {
					addName(&out.cookie, "cookie", name)
				}
			default:
				for _, candidate := range []string{"location", "URL", "documentURI"} {
					if wordAt(word, candidate) {
						end := word + len(candidate)
						next = end
						if boundaryBefore(code, nameStart) &&
							!memberOrCallAfter(code, end) {
							addName(&out.location, "location", name)
						}
						break
					}
				}
			}
		case wordAt(rhs, "location"):
			end := rhs + len("location")
			if dot := skipRegexSpace(code, end); dot < len(code) && code[dot] == '.' {
				prop := skipRegexSpace(code, dot+1)
				for _, candidate := range []string{"href", "origin", "search", "hash", "pathname"} {
					if wordAt(prop, candidate) {
						end = prop + len(candidate)
						break
					}
				}
			}
			next = end
			if boundaryBefore(code, nameStart) &&
				!memberOrCallAfter(code, end) {
				addName(&out.location, "location", name)
			}
		}
	}
	// Destructured bindings: {clipboard} / {clipboard: cb}
	// from navigator, {cookie} / {cookie: c} from document.
	if strings.Contains(code, "{") {
		if strings.Contains(code, "clipboard") {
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
		}
		if strings.Contains(code, "cookie") {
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
		}
	}
	// Alias-of-alias bindings (2026-12-29): a variable
	// bound to an existing alias — const cb2 = cb — is
	// the same shape at its use sites. Iterate to a
	// fixed point so chains of any depth resolve; the
	// per-kind caps and the seen set bound the work. A
	// right-hand side that continues into a member or
	// call binds that member, not the alias, and is
	// rejected exactly as in the direct bindings above.
	if len(out.nav)+len(out.clip)+len(out.cookie)+len(out.location)+len(out.bound)+len(out.method) > 0 {
		dependents := map[string][]string{}
		for next := 0; next < len(code); {
			j := strings.IndexByte(code[next:], '=')
			if j < 0 {
				break
			}
			eq := next + j
			next = eq + 1
			i := eq
			for i > 0 && isRegexSpace(code[i-1]) {
				i--
			}
			runEnd := i
			for i > 0 && isIdentByte(code[i-1]) {
				i--
			}
			nameStart := i
			for nameStart < runEnd && code[nameStart] >= '0' && code[nameStart] <= '9' {
				nameStart++
			}
			if nameStart >= runEnd || !boundaryBefore(code, nameStart) {
				continue
			}
			rhs := skipRegexSpace(code, eq+1)
			rhsEnd, ok := scanIdent(code, rhs)
			if !ok || memberOrCallAfter(code, rhsEnd) {
				continue
			}
			// The alias must be the whole right-hand
			// side (or a logical fallback head): a
			// chained assignment, comparison or arrow
			// head binds a different value.
			rest := code[firstNonSpace(code, rhsEnd):]
			if rest != "" && !strings.ContainsRune(";,)]}", rune(rest[0])) &&
				!strings.HasPrefix(rest, "||") && !strings.HasPrefix(rest, "&&") &&
				!strings.HasPrefix(rest, "??") {
				continue
			}
			name, source := code[nameStart:runEnd], code[rhs:rhsEnd]
			// A global name on either side is the
			// global reference itself, not an alias
			// hop: b = navigator binds the navigator
			// (handled above), never a method some
			// local navigator happened to hold.
			switch name {
			case "navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "document", "location":
				continue
			}
			switch source {
			case "navigator", "window", "globalThis", "self", "top", "parent", "frames", "opener", "document", "location":
				continue
			}
			if source != name {
				dependents[source] = append(dependents[source], name)
			}
		}
		type propagation struct{ kind, name, method string }
		var queue []propagation
		enqueue := func(kind, name, method string) {
			queue = append(queue, propagation{kind, name, method})
		}
		for _, kind := range []struct {
			kind  string
			names []string
		}{
			{"nav", out.nav}, {"clip", out.clip},
			{"cookie", out.cookie}, {"location", out.location},
		} {
			for _, name := range kind.names {
				enqueue(kind.kind, name, "")
			}
		}
		for name, method := range out.bound {
			enqueue("bound", name, method)
		}
		for name, method := range out.method {
			enqueue("method", name, method)
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, name := range dependents[cur.name] {
				switch cur.kind {
				case "bound":
					if _, dup := out.bound[name]; !dup && len(out.bound) < 64 {
						out.bound[name] = cur.method
						enqueue("bound", name, cur.method)
					}
				case "method":
					if _, dup := out.method[name]; !dup && len(out.method) < 64 {
						out.method[name] = cur.method
						enqueue("method", name, cur.method)
					}
				default:
					if seen[[2]string{cur.kind, name}] {
						continue
					}
					switch cur.kind {
					case "nav":
						addName(&out.nav, cur.kind, name)
					case "clip":
						addName(&out.clip, cur.kind, name)
					case "cookie":
						addName(&out.cookie, cur.kind, name)
					case "location":
						addName(&out.location, cur.kind, name)
					}
					if seen[[2]string{cur.kind, name}] {
						enqueue(cur.kind, name, "")
					}
				}
			}
		}
	}
	return out
}

// isRegexSpace reports whether c is in the regexp \s
// class [\t\n\f\r ].
func isRegexSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// parseGlobalQualifier consumes the globalQualifier
// pattern at i: repetitions of
// (window|globalThis|self|top|parent|frames|opener)
// \s* '.' \s* or frames \s* '[' \s* [0-9]+ \s* ']'
// \s* '.' \s*.
func parseGlobalQualifier(code string, i int) int {
	for {
		advanced := false
		for _, word := range []string{"window", "globalThis", "self",
			"top", "parent", "frames", "opener"} {
			if strings.HasPrefix(code[i:], word) {
				j := skipRegexSpace(code, i+len(word))
				if word == "frames" && j < len(code) && code[j] == '[' {
					k := skipRegexSpace(code, j+1)
					digits := k
					for k < len(code) && code[k] >= '0' && code[k] <= '9' {
						k++
					}
					if k > digits {
						if k = skipRegexSpace(code, k); k < len(code) && code[k] == ']' {
							j = skipRegexSpace(code, k+1)
						}
					}
				}
				if j < len(code) && code[j] == '.' {
					i = skipRegexSpace(code, j+1)
					advanced = true
					// A named frame window
					// (frames.myFrame.navigator) is a
					// Window object as frames[0] is
					// (2026-12-29b): consume the frame
					// name segment when a member follows
					// it and it is not the member itself.
					if word == "frames" {
						k := i
						for k < len(code) && isIdentByte(code[k]) {
							k++
						}
						name := code[i:k]
						dot := skipRegexSpace(code, k)
						if name != "" && name != "navigator" &&
							name != "document" && name != "location" &&
							dot < len(code) && code[dot] == '.' {
							i = skipRegexSpace(code, dot+1)
						}
					}
				}
				break
			}
		}
		if !advanced {
			return i
		}
	}
}

// firstNonSpace returns the first index at or after end
// that is not unicode whitespace — the leading half of
// strings.TrimSpace, without scanning the whole tail.
func firstNonSpace(code string, end int) int {
	for end < len(code) {
		if code[end] < 0x80 {
			if !isRegexSpace(code[end]) && code[end] != '\v' {
				return end
			}
			end++
			continue
		}
		r, size := utf8.DecodeRuneInString(code[end:])
		if !unicode.IsSpace(r) {
			return end
		}
		end += size
	}
	return end
}

// memberOrCallAfter reports whether the expression at
// end continues into a member access or call.
func memberOrCallAfter(code string, end int) bool {
	i := firstNonSpace(code, end)
	return i < len(code) && (code[i] == '.' || code[i] == '[' || code[i] == '(')
}

// identStarts returns the offsets of bare uses of name:
// not glued to a preceding identifier/dot, not an
// object-literal key, and not an assignment target.
func identStarts(code, name string) []int {
	var starts []int
	for next := 0; next < len(code); {
		j := strings.Index(code[next:], name)
		if j < 0 {
			break
		}
		start := next + j
		end := start + len(name)
		if end < len(code) && isIdentByte(code[end]) {
			next = start + 1 // \b fails; overlapping uses still count
			continue
		}
		next = end
		if !boundaryBefore(code, start) || isObjectKey(code, start, end) {
			continue
		}
		rest := code[firstNonSpace(code, end):]
		if strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") &&
			!strings.HasPrefix(rest, "=>") {
			continue
		}
		starts = append(starts, start)
	}
	return starts
}

// sourceStarts returns the sorted start offsets of every
// boundary-clean match parse finds at a candidate start.
func sourceStarts(code string, starts []int,
	parse func(start int) (int, bool)) []int {
	var out []int
	forEachCandidateMatch(code, starts, parse, func(start, end int) {
		if boundaryBefore(code, start) {
			out = append(out, start)
		}
	})
	return out
}

// locationStarts is sourceStarts for the location
// source, minus object-literal keys: in
// writeText({location: 1}) the bare word is a key, not
// the page location, while {location} shorthand and a
// ternary a ? location : b are real location values.
func locationStarts(code string, starts []int) []int {
	var out []int
	forEachCandidateMatch(code, starts,
		func(start int) (int, bool) { return matchLocationSource(code, start) },
		func(start, end int) {
			if !boundaryBefore(code, start) {
				return
			}
			// The bare-location alternative consumes one
			// trailing non-identifier byte (often the ':'
			// itself), so trim it before comparing.
			word := strings.TrimRight(code[start:end], " \t\n\r:;,)}]")
			if word == "location" && isObjectKey(code, start, end) {
				return
			}
			out = append(out, start)
		})
	return out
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

// matchingCloses maps each wanted opening bracket
// offset to its matching closing bracket offset in one
// stack pass; unterminated openers are absent (their
// argument list runs to the end). Bracket types are not
// distinguished, matching the previous depth-counting
// semantics. Only wanted opens are recorded, so a body
// full of brackets does not build a map entry per pair.
func matchingCloses(code string, opens []int) map[int]int {
	closes := make(map[int]int, len(opens))
	if len(opens) == 0 {
		return closes
	}
	want := append([]int(nil), opens...)
	sort.Ints(want)
	var stack []int
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			stack = append(stack, i)
		case ')', ']', '}':
			if len(stack) > 0 {
				open := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if j := sort.SearchInts(want, open); j < len(want) && want[j] == open {
					closes[open] = i
				}
			}
		}
	}
	return closes
}

// literalConcat decodes a placeholder or placeholder
// concatenation capture to its literal value.
func literalConcat(literals []string, capture string) string {
	var value strings.Builder
	for i := 0; i < len(capture); i++ {
		if capture[i] != '\x01' {
			continue
		}
		j := i + 1
		for j < len(capture) && capture[j] >= '0' && capture[j] <= '9' {
			j++
		}
		if j > i+1 && j < len(capture) && capture[j] == '\x02' {
			value.WriteString(literalValue(literals, capture[i+1:j]))
			i = j
		}
	}
	return value.String()
}

// normalizeLabel folds an identity label so padded,
// unicode-spaced or disguised spellings of one identity
// aggregate together; secret/comma/email labels redact
// as a stable hash and cannot inject lines.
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
	label = strings.Join(strings.Fields(label), " ")
	return scrubLabelReview(label)
}

// normalizeMethod folds disguised spellings and drops
// whitespace/control/format characters inside it, so
// padded spellings aggregate together; a secret-shaped
// or non-method shape redacts.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return normalizeMethodReview(method)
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
	if err != nil {
		return "/"
	}
	return templateOfURL(u)
}

func templateOfURL(u *url.URL) string {
	if u.Path == "" {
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
			parts = append(parts, foldSegmentReview(seg))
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
