package fetchguard

import (
	"regexp"
	"sort"
	"strings"
)

// Review 2026-12-29b: an alias chain through the global
// object itself — const a = window; const b = a;
// b.<member> — reaches the same global as window.<member>,
// as does a destructured window (const {window: a} =
// globalThis). rewriteGlobalAliasChain29b canonicalises
// the head of such a member access to a global-object
// name, tracking assignments in source order: a use
// before the assignment, or after the alias is
// reassigned to something else, is not rewritten, and an
// alias taken from a shadowed or reassigned global name
// is never tracked. Only a pure global expression is an
// alias source (window, globalThis.self, a tracked
// alias, optionally parenthesised); anything glued to a
// dynamic part is not guessed.

const ga29bIdent = `[A-Za-z_$][A-Za-z0-9_$]*`

var (
	ga29bAssignRe      = regexp.MustCompile(`(` + ga29bIdent + `)\s*(\?\?|\|\||&&)?=`)
	ga29bCompoundRe    = regexp.MustCompile(`(` + ga29bIdent + `)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=|&=|\|=|\^=)`)
	ga29bDestructureRe = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=`)
	ga29bDeclRe        = regexp.MustCompile(`\b(?:const|let|var|function|class)\s+(` + ga29bIdent + `)\b`)
	ga29bParamRe       = regexp.MustCompile(`\bfunction\s*(?:` + ga29bIdent + `)?\s*\(([^()]*)\)|\(([^()]*)\)\s*=>`)
	ga29bCatchRe       = regexp.MustCompile(`\bcatch\s*\(\s*(` + ga29bIdent + `)`)
	ga29bArrowRe       = regexp.MustCompile(`\b(` + ga29bIdent + `)\s*=>`)
	ga29bImportRe      = regexp.MustCompile(`\bimport\s+(` + ga29bIdent + `)\b`)
	ga29bIdentRe       = regexp.MustCompile(ga29bIdent)
)

var ga29bGlobals = []string{"window", "globalThis", "self"}

func ga29bIsGlobal(name string) bool {
	return name == "window" || name == "globalThis" || name == "self"
}

func ga29bIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func ga29bSkipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	return i
}

func ga29bPrevNonSpace(s string, i int) byte {
	for i > 0 {
		i--
		if s[i] != ' ' && s[i] != '\t' && s[i] != '\n' &&
			s[i] != '\r' && s[i] != '\f' && s[i] != '\v' {
			return s[i]
		}
	}
	return 0
}

// ga29bQuoteSpans returns the spans of string/template
// literals in code, so assignment-shaped text inside a
// literal never tracks an alias and a member access
// quoted inside one is not rewritten. Lexed code carries
// placeholders instead of quotes and yields no spans.
func ga29bQuoteSpans(code string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(code); i++ {
		c := code[i]
		if c != '\'' && c != '"' && c != '`' {
			continue
		}
		start := i
		i++
		for i < len(code) {
			if code[i] == '\\' {
				i += 2
				continue
			}
			if code[i] == c {
				break
			}
			if c != '`' && code[i] == '\n' {
				break
			}
			i++
		}
		if i > len(code) {
			i = len(code)
		}
		end := i
		if end < len(code) && code[end] == c {
			end++
		}
		spans = append(spans, [2]int{start, end})
		i = end - 1
	}
	return spans
}

func ga29bInSpans(spans [][2]int, at int) bool {
	i := sort.Search(len(spans), func(i int) bool {
		return spans[i][1] > at
	})
	return i < len(spans) && spans[i][0] <= at && at < spans[i][1]
}

// ga29bPureGlobal reports whether rhs is exactly a
// global-object expression: a global name that is not
// shadowed/reassigned away, or a tracked alias,
// optionally parenthesised and followed by .window /
// .self / .globalThis members, ending the assignment.
func ga29bPureGlobal(rhs string, tracked, badGlobals map[string]bool) bool {
	if len(rhs) > 512 {
		rhs = rhs[:512]
	}
	i := ga29bSkipSpace(rhs, 0)
	parens := 0
	for i < len(rhs) && rhs[i] == '(' {
		parens++
		i = ga29bSkipSpace(rhs, i+1)
	}
	m := ga29bIdentRe.FindStringIndex(rhs[i:])
	if m == nil || m[0] != 0 {
		return false
	}
	head := rhs[i : i+m[1]]
	if ga29bIsGlobal(head) {
		if badGlobals[head] {
			return false
		}
	} else if !tracked[head] {
		return false
	}
	i += m[1]
	for {
		i = ga29bSkipSpace(rhs, i)
		if i >= len(rhs) {
			return parens == 0
		}
		switch {
		case rhs[i] == '.' || i+1 < len(rhs) && rhs[i] == '?' && rhs[i+1] == '.':
			if rhs[i] == '?' {
				i++
			}
			i = ga29bSkipSpace(rhs, i+1)
			if i < len(rhs) && rhs[i] == '[' {
				// Bracket member with a quoted name:
				// ['window'] (lexed placeholders are
				// not decoded here and do not count).
				j := ga29bSkipSpace(rhs, i+1)
				if j >= len(rhs) || rhs[j] != '\'' && rhs[j] != '"' && rhs[j] != '`' {
					return false
				}
				quote := rhs[j]
				k := strings.IndexByte(rhs[j+1:], quote)
				if k < 0 || !ga29bIsGlobal(rhs[j+1:j+1+k]) {
					return false
				}
				i = ga29bSkipSpace(rhs, j+1+k+1)
				if i >= len(rhs) || rhs[i] != ']' {
					return false
				}
				i++
				continue
			}
			m = ga29bIdentRe.FindStringIndex(rhs[i:])
			if m == nil || m[0] != 0 || !ga29bIsGlobal(rhs[i:i+m[1]]) {
				return false
			}
			i += m[1]
		case rhs[i] == ')' && parens > 0:
			parens--
			i++
		default:
			if parens != 0 {
				return false
			}
			switch rhs[i] {
			case ';', ',', ']', '}', ')':
				return true
			case '\n', '\r':
				j := ga29bSkipSpace(rhs, i)
				return j >= len(rhs) ||
					!strings.ContainsRune(".[(`+-*/%&|^?:<>=!", rune(rhs[j]))
			}
			return false
		}
	}
}

// ga29bParamNames extracts the bound names from a
// parameter list's text.
func ga29bParamNames(params string) []string {
	var names []string
	for _, part := range strings.Split(params, ",") {
		part = strings.TrimSpace(part)
		if idx := strings.Index(part, ":"); idx >= 0 {
			part = strings.TrimSpace(part[idx+1:])
		}
		if idx := strings.Index(part, "="); idx >= 0 {
			part = part[:idx]
		}
		if m := ga29bIdentRe.FindString(part); m != "" &&
			!strings.HasPrefix(part, ".") {
			names = append(names, m)
		}
	}
	return names
}

func rewriteGlobalAliasChain29b(code string) string {
	if !strings.Contains(code, "=") ||
		!strings.Contains(code, "window") &&
			!strings.Contains(code, "globalThis") &&
			!strings.Contains(code, "self") {
		return code
	}
	quotes := ga29bQuoteSpans(code)

	type event struct {
		at    int
		kind  int // 0 assign, 1 invalidate, 2 destructure-define
		name  string
		rhs   string
		logic bool
	}
	var events []event
	var destructureSpans, paramSpans [][2]int

	// Destructuring: const {window: a} = globalThis binds
	// a to the global; other entries binding a name from
	// the same object invalidate any tracked alias of it
	// unless the key itself names the global object.
	rhsShadowed := map[string]bool{}
	replBlocked := map[string]bool{}
	for _, m := range ga29bDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if ga29bInSpans(quotes, m[0]) {
			continue
		}
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		rhs := code[m[1]:]
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			entry = strings.TrimSpace(entry)
			key, target, found := strings.Cut(entry, ":")
			key = strings.Trim(strings.TrimSpace(key), `'"`+"`")
			if !found {
				target = key
			}
			target, _, _ = strings.Cut(target, "=")
			target = strings.TrimSpace(target)
			if !ga29bIdentRe.MatchString(target) ||
				ga29bIdentRe.FindString(target) != target {
				continue
			}
			if ga29bIsGlobal(key) {
				replBlocked[key] = true
				if target == key {
					// const {window} = <rhs> binds
					// window itself.
					head := ga29bIdentRe.FindString(
						strings.TrimLeft(rhs, " \t\r\n("))
					if !ga29bIsGlobal(head) {
						rhsShadowed[key] = true
					}
					continue
				}
				events = append(events, event{m[0], 2, target, rhs, false})
			} else {
				if ga29bIsGlobal(target) {
					rhsShadowed[target] = true
					replBlocked[target] = true
				}
				events = append(events, event{m[0], 1, target, "", false})
			}
		}
	}
	// Parameter lists: a parameter shadows any alias of
	// the same name from that point (scope-blind and
	// conservative, as elsewhere in these guards).
	for _, m := range ga29bParamRe.FindAllStringSubmatchIndex(code, -1) {
		if ga29bInSpans(quotes, m[0]) {
			continue
		}
		paramSpans = append(paramSpans, [2]int{m[0], m[1]})
		params := ""
		if m[2] >= 0 {
			params = code[m[2]:m[3]]
		} else if m[4] >= 0 {
			params = code[m[4]:m[5]]
		}
		for _, name := range ga29bParamNames(params) {
			events = append(events, event{m[0], 1, name, "", false})
			if ga29bIsGlobal(name) {
				rhsShadowed[name] = true
				replBlocked[name] = true
			}
		}
	}
	for _, re := range []*regexp.Regexp{ga29bCatchRe, ga29bArrowRe, ga29bImportRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if ga29bInSpans(quotes, m[0]) {
				continue
			}
			name := code[m[2]:m[3]]
			events = append(events, event{m[0], 1, name, "", false})
			if ga29bIsGlobal(name) {
				rhsShadowed[name] = true
				replBlocked[name] = true
			}
		}
	}
	for _, m := range ga29bDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if ga29bInSpans(quotes, m[0]) ||
			ga29bInSpans(destructureSpans, m[0]) {
			continue
		}
		name := code[m[2]:m[3]]
		events = append(events, event{m[0], 1, name, "", false})
		if ga29bIsGlobal(name) {
			rhsShadowed[name] = true
			replBlocked[name] = true
		}
	}
	for _, m := range ga29bAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if ga29bInSpans(quotes, m[0]) ||
			ga29bInSpans(destructureSpans, m[0]) ||
			ga29bInSpans(paramSpans, m[0]) ||
			ga29bPrevNonSpace(code, m[0]) == '.' {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue // ==, === or =>
		}
		name := code[m[2]:m[3]]
		rhs := code[m[1]:]
		if len(rhs) > 512 {
			rhs = rhs[:512]
		}
		events = append(events, event{m[0], 0, name, rhs, m[4] >= 0})
		if ga29bIsGlobal(name) &&
			!ga29bPureGlobal(rhs, nil, nil) {
			replBlocked[name] = true
		}
	}
	for _, m := range ga29bCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if ga29bInSpans(quotes, m[0]) ||
			ga29bInSpans(destructureSpans, m[0]) ||
			ga29bPrevNonSpace(code, m[0]) == '.' {
			continue
		}
		events = append(events,
			event{m[0], 1, code[m[2]:m[3]], "", false})
	}
	if len(events) == 0 {
		return code
	}
	// The canonical qualifier must itself be unshadowed in
	// the snippet, or the rewritten spelling would be
	// suppressed (or worse, read as the local binding).
	replacement := ""
	for _, g := range ga29bGlobals {
		if !replBlocked[g] {
			replacement = g
			break
		}
	}
	if replacement == "" {
		return code
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].at < events[j].at
	})

	tracked := map[string]bool{}
	trackedCount := 0
	badGlobals := map[string]bool{}
	for g, bad := range rhsShadowed {
		badGlobals[g] = bad
	}
	track := func(name string, on bool) {
		if ga29bIsGlobal(name) {
			return
		}
		if on && !tracked[name] && trackedCount < 64 {
			tracked[name] = true
			trackedCount++
		} else if !on && tracked[name] {
			tracked[name] = false
			trackedCount--
		}
	}
	rewriteSeg := func(seg string, base int) string {
		if trackedCount == 0 {
			return seg
		}
		var b strings.Builder
		changed := false
		for i := 0; i < len(seg); {
			c := seg[i]
			if !(c == '_' || c == '$' || c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' || c >= 0x80) {
				b.WriteByte(c)
				i++
				continue
			}
			j := i + 1
			for j < len(seg) && ga29bIdentByte(seg[j]) {
				j++
			}
			name := seg[i:j]
			next := ga29bSkipSpace(seg, j)
			member := next < len(seg) && (seg[next] == '.' ||
				seg[next] == '[' ||
				seg[next] == '?' && next+1 < len(seg) && seg[next+1] == '.')
			prev := ga29bPrevNonSpace(code, base+i)
			if tracked[name] && member && prev != '.' &&
				!ga29bInSpans(quotes, base+i) {
				b.WriteString(replacement)
				changed = true
			} else {
				b.WriteString(name)
			}
			i = j
		}
		if !changed {
			return seg
		}
		return b.String()
	}

	var out strings.Builder
	out.Grow(len(code))
	pos := 0
	for _, e := range events {
		if e.at > pos {
			out.WriteString(rewriteSeg(code[pos:e.at], pos))
			pos = e.at
		}
		switch e.kind {
		case 1:
			track(e.name, false)
			if ga29bIsGlobal(e.name) {
				badGlobals[e.name] = true
			}
		case 2:
			pure := ga29bPureGlobal(e.rhs, tracked, badGlobals)
			track(e.name, pure)
		case 0:
			if e.logic {
				continue // a ||= window keeps any prior value
			}
			pure := ga29bPureGlobal(e.rhs, tracked, badGlobals)
			track(e.name, pure)
			if ga29bIsGlobal(e.name) {
				badGlobals[e.name] = !pure
			}
		}
	}
	out.WriteString(rewriteSeg(code[pos:], pos))
	return out.String()
}

// A parenthesised optional-chain callee ((window?.fetch)
// (...)) is the same fetch call as window?.fetch(...):
// grouping parentheses do not change the callee. Strip
// them so the one matcher judges every spelling. A '('
// glued to a value (foo(window.fetch)(...)) is a call
// result, not grouping, and is left alone.
var ga29bParenFetchRe = regexp.MustCompile(
	`(\(+)\s*((?:window|globalThis|self)\s*(?:\?\.\s*fetch|\.\s*fetch)|fetch)\s*(\)+)\s*(\?\.)?\s*\(`)

func normalizeParenFetch29b(code string) string {
	if !strings.Contains(code, "(") {
		return code
	}
	var out strings.Builder
	pos := 0
	for _, m := range ga29bParenFetchRe.FindAllStringSubmatchIndex(code, -1) {
		if len(code[m[2]:m[3]]) != len(code[m[6]:m[7]]) {
			continue
		}
		if prev := ga29bPrevNonSpace(code, m[0]); prev == '.' ||
			prev == ')' || prev == ']' || ga29bIdentByte(prev) {
			continue
		}
		out.WriteString(code[pos:m[0]])
		out.WriteString(code[m[4]:m[5]])
		if m[8] >= 0 {
			out.WriteString("?.")
		}
		out.WriteString("(")
		pos = m[1]
	}
	if pos == 0 {
		return code
	}
	out.WriteString(code[pos:])
	return out.String()
}
