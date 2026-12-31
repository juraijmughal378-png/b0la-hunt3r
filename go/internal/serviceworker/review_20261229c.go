package serviceworker

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Review 2026-12-29c: string-eval forms, Reflect.get and
// named frames. A string handed to eval, Function,
// setTimeout or setInterval (directly, qualified through
// the global object, or through a tracked alias of one)
// is executed code, not inert quoted text, so its decoded
// contents are spliced back as live code for the scan.
// Reflect.get(head, "member") is head.member, including
// through a Reflect / Reflect.get alias and nested
// Reflect.get. A named frame (window.frames.ad,
// frames['ad'], frames[0]) and the parent/top/opener
// qualifiers are window objects, so they canonicalise to
// window. A member alias chain (const f = window.fetch;
// const g = f; g(...)) is rewritten to the member it
// names. Everything is conservative: a shadowed
// eval/Reflect/frames/parent/top/opener, a non-global
// eval owner, a reassigned alias, a use before its alias
// assignment, or a string glued to a dynamic part is
// never guessed.

var c29Members = []string{"serviceWorker"}
var c29BareMembers = []string(nil)

const c29Ident = `[A-Za-z_$][A-Za-z0-9_$]*`

var (
	c29IdentRe           = regexp.MustCompile(c29Ident)
	c29DeclRe            = regexp.MustCompile(`\b(?:const|let|var|function|class)\s+(` + c29Ident + `)\b`)
	c29ParamRe           = regexp.MustCompile(`\bfunction\s*(?:` + c29Ident + `)?\s*\(([^()]*)\)|\(([^()]*)\)\s*=>`)
	c29CatchRe           = regexp.MustCompile(`\bcatch\s*\(\s*(` + c29Ident + `)`)
	c29ArrowRe           = regexp.MustCompile(`\b(` + c29Ident + `)\s*=>`)
	c29ImportRe          = regexp.MustCompile(`\bimport\s+(` + c29Ident + `)\b`)
	c29AssignRe          = regexp.MustCompile(`(` + c29Ident + `)\s*(?:\?\?|\|\||&&)?=`)
	c29CompoundRe        = regexp.MustCompile(`(` + c29Ident + `)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=|&=|\|=|\^=)`)
	c29ChainRe           = regexp.MustCompile(`^` + c29Ident + `(?:\s*(?:\.|\?\.)\s*` + c29Ident + `)*`)
	c29FramesQualifiedRe = regexp.MustCompile(
		`\b(window|globalThis|self|parent|top|opener)(?:\s*\?\.)?\s*\.\s*frames(?:\s*\?\.)?\s*(?:\.\s*(` + c29Ident +
			`)|\[\s*(?:'([^'\n]*)'|"([^"\n]*)"|` + "`([^`]*)`" + `|[0-9]+)\s*\])`)
	c29FramesBareRe = regexp.MustCompile(
		`(^|[^\w$.])frames(?:\s*\?\.)?\s*(?:\.\s*(` + c29Ident +
			`)|\[\s*(?:'([^'\n]*)'|"([^"\n]*)"|` + "`([^`]*)`" + `|[0-9]+)\s*\])`)
	c29GlobalChainRe = regexp.MustCompile(
		`\b(?:window|globalThis|self)(?:\s*(?:\.|\?\.)\s*(?:window|self|globalThis|top|parent|opener)\b)+`)
	c29FrameQualifierRe = regexp.MustCompile(
		`(^|[^\w$.])(parent|top|opener)(\s*(?:\.|\?\.)\s*)`)
)

func rewrite20261229c(code string) string {
	if code == "" {
		return code
	}
	code = c29Frames(code)
	for i := 0; i < 4; i++ {
		next := c29StringEval(code)
		if next == code {
			break
		}
		code = next
	}
	code = c29Frames(code)
	code = c29ReflectGet(code)
	code = c29MemberAliases(code)
	return code
}

func c29IdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func c29SkipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	return i
}

func c29PrevNonSpace(s string, i int) int {
	for i > 0 {
		i--
		if s[i] != ' ' && s[i] != '\t' && s[i] != '\n' &&
			s[i] != '\r' && s[i] != '\f' && s[i] != '\v' {
			return i
		}
	}
	return -1
}

// c29LiteralSpans returns string/template literal text
// spans; template interpolations are live code and are
// not part of a span.
func c29LiteralSpans(code string) [][2]int {
	var spans [][2]int
	var scan func(i int, stopBrace bool) int
	scan = func(i int, stopBrace bool) int {
		brace := 0
		for i < len(code) {
			c := code[i]
			if stopBrace && c == '}' && brace == 0 {
				return i
			}
			switch {
			case c == '{':
				brace++
				i++
			case c == '}':
				brace--
				i++
			case c == '\'' || c == '"':
				start := i
				i++
				for i < len(code) {
					if code[i] == '\\' {
						i += 2
						continue
					}
					if code[i] == c || code[i] == '\n' {
						break
					}
					i++
				}
				if i < len(code) && code[i] == c {
					i++
				}
				spans = append(spans, [2]int{start, i})
			case c == '`':
				start := i
				i++
				for i < len(code) {
					if code[i] == '\\' {
						i += 2
						continue
					}
					if code[i] == '`' {
						i++
						break
					}
					if code[i] == '$' && i+1 < len(code) && code[i+1] == '{' {
						spans = append(spans, [2]int{start, i + 2})
						i = scan(i+2, true)
						if i < len(code) && code[i] == '}' {
							i++
						}
						start = i
						continue
					}
					i++
				}
				if start < i {
					spans = append(spans, [2]int{start, i})
				}
			default:
				i++
			}
		}
		return i
	}
	scan(0, false)
	sort.Slice(spans, func(a, b int) bool { return spans[a][0] < spans[b][0] })
	return spans
}

func c29InSpans(spans [][2]int, at int) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i][1] > at })
	return i < len(spans) && spans[i][0] <= at && at < spans[i][1]
}

func c29Declared(code string, spans [][2]int) map[string]bool {
	declared := map[string]bool{}
	add := func(name string, at int) {
		if name != "" && !c29InSpans(spans, at) {
			declared[name] = true
		}
	}
	for _, m := range c29DeclRe.FindAllStringSubmatchIndex(code, -1) {
		add(code[m[2]:m[3]], m[0])
	}
	for _, m := range c29ParamRe.FindAllStringSubmatchIndex(code, -1) {
		params := ""
		at := m[0]
		if m[2] >= 0 {
			params = code[m[2]:m[3]]
		} else if m[4] >= 0 {
			params = code[m[4]:m[5]]
		}
		for _, part := range strings.Split(params, ",") {
			name := c29IdentRe.FindString(strings.TrimSpace(part))
			add(name, at)
		}
	}
	for _, re := range []*regexp.Regexp{c29CatchRe, c29ArrowRe, c29ImportRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			add(code[m[2]:m[3]], m[0])
		}
	}
	// An assignment to a global-shaped name (top = {...},
	// eval = fn) shadows it for our purposes, as a
	// declaration does.
	plain, compound := c29AssignCounts(code, spans)
	for name := range plain {
		declared[name] = true
	}
	for name := range compound {
		declared[name] = true
	}
	return declared
}

// c29AssignCounts counts plain and compound assignments
// per name, ignoring member assignments and comparisons.
func c29AssignCounts(code string, spans [][2]int) (plain, compound map[string]int) {
	plain = map[string]int{}
	compound = map[string]int{}
	for _, m := range c29AssignRe.FindAllStringSubmatchIndex(code, -1) {
		if c29InSpans(spans, m[0]) {
			continue
		}
		if p := c29PrevNonSpace(code, m[0]); p >= 0 &&
			code[p] == '.' {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		plain[code[m[2]:m[3]]]++
	}
	for _, m := range c29CompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if c29InSpans(spans, m[0]) {
			continue
		}
		if p := c29PrevNonSpace(code, m[0]); p >= 0 &&
			code[p] == '.' {
			continue
		}
		compound[code[m[2]:m[3]]]++
	}
	return plain, compound
}

type c29Alias struct {
	name  string
	repl  string
	from  int
	plain bool
}

// c29ValidAliases keeps aliases assigned exactly once
// (the alias assignment itself) and never compounded.
func c29ValidAliases(aliases []c29Alias, plain, compound map[string]int) []c29Alias {
	var out []c29Alias
	seen := map[string]int{}
	for _, a := range aliases {
		seen[a.name]++
	}
	for _, a := range aliases {
		want := 0
		if a.plain {
			want = 1
		}
		if seen[a.name] == 1 && plain[a.name] == want && compound[a.name] == 0 {
			out = append(out, a)
		}
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// c29KnownMembers are window properties: frames.navigator
// is the navigator (frames is the window itself), not a
// frame named "navigator", while frames.ad is a named
// frame. A known member therefore stays a member of the
// canonical global; an unknown name is the frame.
var c29KnownMembers = map[string]bool{
	"window": true, "self": true, "globalThis": true,
	"frames": true, "parent": true, "top": true, "opener": true,
	"navigator": true, "fetch": true, "Worker": true,
	"SharedWorker": true, "EventSource": true,
	"WebTransport": true, "RTCPeerConnection": true,
	"webkitRTCPeerConnection": true, "mozRTCPeerConnection": true,
	"XMLHttpRequest": true, "Reflect": true, "eval": true,
	"Function": true, "setTimeout": true, "setInterval": true,
	"location": true, "document": true, "serviceWorker": true,
	"open": true, "close": true, "postMessage": true,
	"name": true, "length": true, "history": true,
	"localStorage": true, "sessionStorage": true,
	"console": true, "Blob": true, "URL": true,
	"Request": true, "Response": true, "Headers": true,
	"WebSocket": true,
}

func c29CanonicalGlobal(declared map[string]bool) string {
	for _, name := range []string{"window", "self", "globalThis"} {
		if !declared[name] {
			return name
		}
	}
	return "window"
}

func c29Frames(code string) string {
	// Cheap gate: no frame/global-chain spelling possible.
	if !strings.Contains(code, "frames") &&
		!strings.Contains(code, "parent") &&
		!strings.Contains(code, "opener") &&
		!strings.Contains(code, "top.") &&
		!strings.Contains(code, "top?.") &&
		!strings.Contains(code, ".window") &&
		!strings.Contains(code, ".self") &&
		!strings.Contains(code, ".globalThis") &&
		!strings.Contains(code, ".top") &&
		!strings.Contains(code, ".parent") &&
		!strings.Contains(code, ".opener") {
		return code
	}
	declared := c29Declared(code, c29LiteralSpans(code))
	canonical := c29CanonicalGlobal(declared)
	frameName := func(sub []string, dot, sq, dq, bt int) string {
		for _, idx := range []int{dot, sq, dq, bt} {
			if sub[idx] != "" {
				return sub[idx]
			}
		}
		return ""
	}
	for pass := 0; pass < 3; pass++ {
		before := code
		code = c29FramesQualifiedRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := c29FramesQualifiedRe.FindStringSubmatch(m)
			if declared[sub[1]] {
				return m
			}
			if name := frameName(sub, 2, 3, 4, 5); c29KnownMembers[name] {
				return canonical + "." + name
			}
			return canonical
		})
		if !declared["frames"] {
			code = c29FramesBareRe.ReplaceAllStringFunc(code, func(m string) string {
				sub := c29FramesBareRe.FindStringSubmatch(m)
				if name := frameName(sub, 2, 3, 4, 5); c29KnownMembers[name] {
					return sub[1] + canonical + "." + name
				}
				return sub[1] + canonical
			})
		}
		code = c29GlobalChainRe.ReplaceAllStringFunc(code, func(m string) string {
			head := c29IdentRe.FindString(m)
			if declared[head] {
				return m
			}
			return canonical
		})
		code = c29FrameQualifierRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := c29FrameQualifierRe.FindStringSubmatch(m)
			if declared[sub[2]] {
				return m
			}
			return sub[1] + canonical + sub[3]
		})
		if code == before {
			break
		}
	}
	return code
}

// c29ParseLiteral parses one string/template literal at i
// (no template interpolation) and returns its decoded
// value and the index just past it.
func c29ParseLiteral(s string, i int) (string, int, bool) {
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if quote != '`' && c == '\n' {
			return "", i, false
		}
		if c != '\\' {
			b.WriteByte(c)
			i++
			continue
		}
		i++
		if i >= len(s) {
			return "", i, false
		}
		e := s[i]
		i++
		switch e {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '\n':
		case '\r':
			if i < len(s) && s[i] == '\n' {
				i++
			}
		case 'x':
			if i+2 <= len(s) {
				if n, err := strconv.ParseInt(s[i:i+2], 16, 32); err == nil {
					b.WriteRune(rune(n))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case 'u':
			if i < len(s) && s[i] == '{' {
				if j := strings.IndexByte(s[i:], '}'); j > 0 {
					if n, err := strconv.ParseInt(s[i+1:i+j], 16, 32); err == nil {
						b.WriteRune(rune(n))
						i += j + 1
						continue
					}
				}
			}
			if i+4 <= len(s) {
				if n, err := strconv.ParseInt(s[i:i+4], 16, 32); err == nil {
					b.WriteRune(rune(n))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(e)
		}
	}
	return "", i, false
}

// c29ParseLiteralConcat parses literal (+ literal)* at i.
func c29ParseLiteralConcat(s string, i int) (string, int, bool) {
	value, end, ok := c29ParseLiteral(s, i)
	if !ok {
		return "", i, false
	}
	for {
		j := c29SkipSpace(s, end)
		if j >= len(s) || s[j] != '+' {
			return value, end, true
		}
		k := c29SkipSpace(s, j+1)
		next, nextEnd, ok := c29ParseLiteral(s, k)
		if !ok {
			return value, end, true
		}
		value += next
		end = nextEnd
	}
}

// c29MatchingParen returns the index of the ')' matching
// the '(' at i, skipping literals and comments.
func c29MatchingParen(s string, i int) int {
	depth := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			_, end, ok := c29ParseLiteral(s, i)
			if ok {
				i = end
				continue
			}
			// Dynamic template: skip to its close crudely.
			i++
			for i < len(s) && s[i] != c {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return -1
			}
			i += 2 + j + 2
		case c == '(':
			depth++
			i++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
			i++
		default:
			i++
		}
	}
	return -1
}

// c29TopLevelArgs splits the argument list between the
// parentheses at open..close into trimmed arg spans.
func c29TopLevelArgs(s string, open, close int) [][2]int {
	var args [][2]int
	depth := 0
	start := open + 1
	for i := start; i < close; i++ {
		c := s[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			if _, end, ok := c29ParseLiteral(s, i); ok {
				i = end - 1
			}
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == ',' && depth == 0:
			args = append(args, [2]int{start, i})
			start = i + 1
		}
	}
	args = append(args, [2]int{start, close})
	return args
}

var c29EvalSources = []string{"eval", "Function", "setTimeout", "setInterval"}

// c29SourceAliases collects aliases of the named globals:
// const e = eval, const F = window.Function, and copies
// of earlier aliases. repl is the source global name.
func c29SourceAliases(code string, spans [][2]int, declared map[string]bool,
	sources []string) []c29Alias {
	plain, compound := c29AssignCounts(code, spans)
	var aliases []c29Alias
	byName := map[string]string{}
	for _, src := range sources {
		re := regexcache.MustCompile(`(` + c29Ident + `)\s*=\s*(?:\(\s*)*` +
			`(?:(window|globalThis|self)\s*(?:\.|\?\.)\s*)?` + src +
			`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			if p := c29PrevNonSpace(code, m[0]); p >= 0 && code[p] == '.' {
				continue
			}
			qual := ""
			if m[4] >= 0 {
				qual = code[m[4]:m[5]]
			}
			if qual == "" && declared[src] {
				continue
			}
			if qual != "" && declared[qual] {
				continue
			}
			name := code[m[2]:m[3]]
			if name == src {
				continue
			}
			aliases = append(aliases, c29Alias{name, src, m[1], true})
			byName[name] = src
		}
	}
	// Copies of aliases, in source order.
	copyRe := regexcache.MustCompile(`(` + c29Ident + `)\s*=\s*(?:\(\s*)*(` +
		c29Ident + `)(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`)
	for _, m := range copyRe.FindAllStringSubmatchIndex(code, -1) {
		if c29InSpans(spans, m[0]) {
			continue
		}
		src, ok := byName[code[m[4]:m[5]]]
		if !ok {
			continue
		}
		name := code[m[2]:m[3]]
		if name == code[m[4]:m[5]] {
			continue
		}
		aliases = append(aliases, c29Alias{name, src, m[1], true})
		byName[name] = src
	}
	return c29ValidAliases(aliases, plain, compound)
}

func c29StringEval(code string) string {
	if !strings.Contains(code, "eval") &&
		!strings.Contains(code, "Function") &&
		!strings.Contains(code, "setTimeout") &&
		!strings.Contains(code, "setInterval") {
		return code
	}
	spans := c29LiteralSpans(code)
	declared := c29Declared(code, spans)
	aliases := c29SourceAliases(code, spans, declared, c29EvalSources)
	aliasOf := map[string]c29Alias{}
	for _, a := range aliases {
		aliasOf[a.name] = a
	}
	var out strings.Builder
	out.Grow(len(code))
	prevSignificant := byte(0)
	prevWord := ""
	i := 0
	for i < len(code) {
		c := code[i]
		// Skip comments, literals and regex literals: an
		// eval-shaped text inside one is not a call.
		if c == '/' && i+1 < len(code) && code[i+1] == '/' {
			j := i
			for j < len(code) && code[j] != '\n' {
				j++
			}
			out.WriteString(code[i:j])
			i = j
			continue
		}
		if c == '/' && i+1 < len(code) && code[i+1] == '*' {
			j := strings.Index(code[i+2:], "*/")
			if j < 0 {
				out.WriteString(code[i:])
				return out.String()
			}
			j += i + 4
			out.WriteString(code[i:j])
			i = j
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			if _, end, ok := c29ParseLiteral(code, i); ok {
				out.WriteString(code[i:end])
				i = end
			} else {
				// Dynamic template: copy one byte; its
				// interpolation is scanned as code.
				out.WriteByte(c)
				i++
			}
			prevSignificant = '"'
			prevWord = ""
			continue
		}
		if c == '/' && c29RegexAllowed(prevSignificant, prevWord) {
			j := i + 1
			inClass := false
			for j < len(code) {
				if code[j] == '\\' {
					j += 2
					continue
				}
				if code[j] == '[' {
					inClass = true
				}
				if code[j] == ']' {
					inClass = false
				}
				if code[j] == '/' && !inClass {
					break
				}
				if code[j] == '\n' {
					break
				}
				j++
			}
			if j < len(code) && code[j] == '/' {
				j++
				for j < len(code) && c29IdentByte(code[j]) {
					j++
				}
				out.WriteString(code[i:j])
				i = j
				prevSignificant = '"'
				prevWord = ""
				continue
			}
		}
		if c29IdentByte(c) && (c < '0' || c > '9') {
			j := i
			for j < len(code) && c29IdentByte(code[j]) {
				j++
			}
			word := code[i:j]
			src, isAlias := "", false
			for _, s := range c29EvalSources {
				if word == s {
					src = s
				}
			}
			if a, ok := aliasOf[word]; ok && i >= a.from {
				src, isAlias = a.repl, true
			}
			if src != "" {
				if end, repl, ok := c29EvalCall(code, i, j, word, src,
					isAlias, declared); ok {
					out.WriteString(repl)
					i = end
					prevSignificant = ')'
					prevWord = ""
					continue
				}
			}
			out.WriteString(word)
			prevSignificant = 'a'
			prevWord = word
			i = j
			continue
		}
		out.WriteByte(c)
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			prevSignificant = c
			if c != '.' {
				prevWord = ""
			}
		}
		i++
	}
	return out.String()
}

func c29RegexAllowed(prev byte, prevWord string) bool {
	switch prevWord {
	case "return", "typeof", "case", "delete", "void", "in", "of",
		"instanceof", "new", "yield", "await", "else", "do":
		return true
	}
	if prevWord != "" {
		return false
	}
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}',
		';', '+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

// c29EvalCall checks the eval-shaped call whose callee
// token is code[start:end] and, when its code argument is
// a plain string literal (concat), returns the rewritten
// call text with that literal spliced as live code.
func c29EvalCall(code string, start, end int, word, src string,
	isAlias bool, declared map[string]bool) (int, string, bool) {
	// Qualifier: bare, or window/globalThis/self member.
	if p := c29PrevNonSpace(code, start); p >= 0 && code[p] == '.' {
		q := p
		if q >= 1 && code[q-1] == '?' {
			q--
		}
		qs := q
		for qs > 0 && c29IdentByte(code[qs-1]) {
			qs--
		}
		qual := code[qs:q]
		if qual != "window" && qual != "globalThis" && qual != "self" {
			return 0, "", false
		}
		if declared[qual] || isAlias {
			return 0, "", false
		}
	} else if !isAlias && declared[src] {
		return 0, "", false
	}
	j := c29SkipSpace(code, end)
	if j+1 < len(code) && code[j] == '?' && code[j+1] == '.' {
		j = c29SkipSpace(code, j+2)
	}
	if j < len(code) && code[j] == ')' {
		// Parenthesised callee: (eval)('...')
		k := c29SkipSpace(code, j+1)
		if k < len(code) && code[k] == '(' {
			j = k
		}
	}
	if j >= len(code) || code[j] != '(' {
		return 0, "", false
	}
	close := c29MatchingParen(code, j)
	if close < 0 {
		return 0, "", false
	}
	args := c29TopLevelArgs(code, j, close)
	arg := args[0]
	if src == "Function" {
		arg = args[len(args)-1]
	}
	a := c29SkipSpace(code, arg[0])
	value, litEnd, ok := c29ParseLiteralConcat(code, a)
	if !ok || c29SkipSpace(code, litEnd) != arg[1] &&
		!(c29SkipSpace(code, litEnd) < arg[1] &&
			strings.TrimSpace(code[litEnd:arg[1]]) == "") {
		return 0, "", false
	}
	if len(value) > 1<<18 {
		return 0, "", false
	}
	repl := code[start:a] + "()=>{" + value + "}" + code[litEnd:close+1]
	return close + 1, repl, true
}

func c29ReflectGet(code string) string {
	if !strings.Contains(code, "Reflect") {
		return code
	}
	spans := c29LiteralSpans(code)
	declared := c29Declared(code, spans)
	plain, compound := c29AssignCounts(code, spans)
	// Aliases: R = Reflect / window.Reflect, and
	// g = Reflect.get / window.Reflect.get / R.get.
	var reflectAliases, getAliases []c29Alias
	reflectByName := map[string]bool{}
	collect := func(re *regexp.Regexp, bareShadow string,
		dst *[]c29Alias, mark func(string)) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			if p := c29PrevNonSpace(code, m[0]); p >= 0 && code[p] == '.' {
				continue
			}
			qual := ""
			if m[4] >= 0 {
				qual = code[m[4]:m[5]]
			}
			if qual == "" && bareShadow != "" && declared[bareShadow] {
				continue
			}
			if qual != "" && declared[qual] {
				continue
			}
			name := code[m[2]:m[3]]
			*dst = append(*dst, c29Alias{name, "", m[1], true})
			if mark != nil {
				mark(name)
			}
		}
	}
	collect(regexcache.MustCompile(`(`+c29Ident+`)\s*=\s*(?:\(\s*)*`+
		`(?:(window|globalThis|self)\s*(?:\.|\?\.)\s*)?Reflect`+
		`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`), "Reflect",
		&reflectAliases, func(n string) { reflectByName[n] = true })
	collect(regexcache.MustCompile(`(`+c29Ident+`)\s*=\s*(?:\(\s*)*`+
		`(?:(window|globalThis|self)\s*(?:\.|\?\.)\s*)?Reflect\s*(?:\.|\?\.)\s*get`+
		`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`), "Reflect",
		&getAliases, nil)
	for name := range reflectByName {
		collect(regexcache.MustCompile(`(`+c29Ident+`)\s*=\s*(?:\(\s*)*`+
			regexp.QuoteMeta(name)+`\s*(?:\.|\?\.)\s*get`+
			`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`), "",
			&getAliases, nil)
	}
	reflectAliases = c29ValidAliases(reflectAliases, plain, compound)
	getAliases = c29ValidAliases(getAliases, plain, compound)
	reflectNames := map[string]c29Alias{}
	for _, a := range reflectAliases {
		reflectNames[a.name] = a
	}
	getNames := map[string]c29Alias{}
	for _, a := range getAliases {
		getNames[a.name] = a
	}

	candidateRe := regexcache.MustCompile(
		`(?:(window|globalThis|self)\s*(?:\.|\?\.)\s*)?Reflect\s*(?:\.|\?\.)\s*get\s*(?:\?\.)?\s*\(`)
	for iter := 0; iter < 64; iter++ {
		spans = c29LiteralSpans(code)
		replaced := false
		// Direct Reflect.get(...) candidates.
		for _, m := range candidateRe.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			qual := ""
			if m[2] >= 0 {
				qual = code[m[2]:m[3]]
			}
			if qual == "" {
				if declared["Reflect"] {
					continue
				}
				if p := c29PrevNonSpace(code, m[0]); p >= 0 &&
					code[p] == '.' {
					continue
				}
			} else if declared[qual] {
				continue
			}
			if next, ok := c29ReflectGetCall(code, m[0], m[1]-1); ok {
				code = next
				replaced = true
				break
			}
		}
		if replaced {
			continue
		}
		// Alias candidates: R.get(...) and g(...).
		type cand struct {
			start int
			open  int
			from  int
			name  string
		}
		var cands []cand
		for name, a := range reflectNames {
			re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*(?:\.|\?\.)\s*get\s*(?:\?\.)?\s*\(`)
			for _, m := range re.FindAllStringIndex(code, -1) {
				if m[0] >= a.from && !c29InSpans(spans, m[0]) {
					cands = append(cands, cand{m[0], m[1] - 1, a.from, name})
				}
			}
		}
		for name, a := range getNames {
			re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
				`\s*(?:\?\.)?\s*\(`)
			for _, m := range re.FindAllStringIndex(code, -1) {
				if m[0] < a.from || c29InSpans(spans, m[0]) {
					continue
				}
				if p := c29PrevNonSpace(code, m[0]); p >= 0 &&
					code[p] == '.' {
					continue
				}
				cands = append(cands, cand{m[0], m[1] - 1, a.from, name})
			}
		}
		sort.Slice(cands, func(a, b int) bool { return cands[a].open < cands[b].open })
		for _, c := range cands {
			if next, ok := c29ReflectGetCall(code, c.start, c.open); ok {
				code = next
				replaced = true
				break
			}
		}
		if !replaced {
			break
		}
	}
	return code
}

// c29ReflectGetCall parses Reflect.get(head, "member"[, x])
// with callee at start and '(' at open, replacing the
// whole call with head.member.
func c29ReflectGetCall(code string, start, open int) (string, bool) {
	close := c29MatchingParen(code, open)
	if close < 0 {
		return code, false
	}
	args := c29TopLevelArgs(code, open, close)
	if len(args) < 2 {
		return code, false
	}
	head := strings.TrimSpace(code[args[0][0]:args[0][1]])
	head = strings.ReplaceAll(head, "?.", ".")
	head = strings.ReplaceAll(head, " ", "")
	head = strings.ReplaceAll(head, "\t", "")
	if !c29ChainRe.MatchString(head) ||
		c29ChainRe.FindString(head) != head {
		return code, false
	}
	if head == "this" || head == "super" ||
		strings.HasPrefix(head, "this.") {
		return code, false
	}
	a := c29SkipSpace(code, args[1][0])
	member, litEnd, ok := c29ParseLiteralConcat(code, a)
	if !ok || strings.TrimSpace(code[litEnd:args[1][1]]) != "" {
		return code, false
	}
	if !c29IdentRe.MatchString(member) ||
		c29IdentRe.FindString(member) != member {
		return code, false
	}
	return code[:start] + head + "." + member + code[close+1:], true
}

func c29MemberAliases(code string) string {
	if len(c29Members) == 0 {
		return code
	}
	// Cheap gate: an alias definition spells the member
	// after a dot, an equals sign or an opening brace.
	possible := false
	for _, member := range c29Members {
		if strings.Contains(code, "."+member) ||
			strings.Contains(code, "="+member) ||
			strings.Contains(code, "= "+member) ||
			strings.Contains(code, "{"+member) ||
			strings.Contains(code, "?."+member) {
			possible = true
		}
	}
	if !possible {
		return code
	}
	spans := c29LiteralSpans(code)
	declared := c29Declared(code, spans)
	plain, compound := c29AssignCounts(code, spans)
	bare := map[string]bool{}
	for _, m := range c29BareMembers {
		bare[m] = true
	}
	type candidate struct {
		alias c29Alias
		at    int
	}
	var cands []candidate
	for _, member := range c29Members {
		// const f = chain.member / const f = member
		re := regexcache.MustCompile(`(` + c29Ident + `)\s*=\s*(?:\(\s*)*(` +
			c29Ident + `(?:\s*(?:\.|\?\.)\s*` + c29Ident + `)*)` +
			`(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			if p := c29PrevNonSpace(code, m[0]); p >= 0 && code[p] == '.' {
				continue
			}
			rhs := strings.ReplaceAll(code[m[4]:m[5]], "?.", ".")
			rhs = strings.ReplaceAll(rhs, " ", "")
			rhs = strings.ReplaceAll(rhs, "\t", "")
			parts := strings.Split(rhs, ".")
			if parts[len(parts)-1] != member {
				continue
			}
			if len(parts) == 1 && !bare[member] {
				continue
			}
			if len(parts) == 1 && declared[member] {
				continue
			}
			if len(parts) > 1 && declared[parts[0]] &&
				(parts[0] == "window" || parts[0] == "globalThis" ||
					parts[0] == "self" || parts[0] == "navigator") {
				continue
			}
			name := code[m[2]:m[3]]
			if name == member && len(parts) == 1 {
				continue
			}
			cands = append(cands, candidate{
				c29Alias{name, rhs, m[1], true}, m[0]})
		}
		// const {member: f} = chain
		dre := regexcache.MustCompile(`\{[^{}]*\b` + member + `\s*:\s*(` +
			c29Ident + `)[^{}]*\}\s*=\s*(?:\(\s*)*(` + c29Ident +
			`(?:\s*(?:\.|\?\.)\s*` + c29Ident + `)*)(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`)
		for _, m := range dre.FindAllStringSubmatchIndex(code, -1) {
			if c29InSpans(spans, m[0]) {
				continue
			}
			chain := strings.ReplaceAll(code[m[4]:m[5]], "?.", ".")
			chain = strings.ReplaceAll(chain, " ", "")
			chain = strings.ReplaceAll(chain, "\t", "")
			head := strings.Split(chain, ".")[0]
			if declared[head] && (head == "window" ||
				head == "globalThis" || head == "self" ||
				head == "navigator") {
				continue
			}
			cands = append(cands, candidate{
				c29Alias{code[m[2]:m[3]], chain + "." + member, m[1], false}, m[0]})
		}
	}
	sort.Slice(cands, func(a, b int) bool { return cands[a].at < cands[b].at })
	// Copies of earlier aliases: const g = f.
	byName := map[string]c29Alias{}
	var aliases []c29Alias
	for _, c := range cands {
		aliases = append(aliases, c.alias)
		if _, ok := byName[c.alias.name]; !ok {
			byName[c.alias.name] = c.alias
		}
	}
	copyRe := regexcache.MustCompile(`(` + c29Ident + `)\s*=\s*(?:\(\s*)*(` +
		c29Ident + `)(?:\s*\))*\s*(?:[;,\]\)\}]|\r?\n|$)`)
	for _, m := range copyRe.FindAllStringSubmatchIndex(code, -1) {
		if c29InSpans(spans, m[0]) {
			continue
		}
		src, ok := byName[code[m[4]:m[5]]]
		if !ok || m[0] < src.from {
			continue
		}
		name := code[m[2]:m[3]]
		if name == code[m[4]:m[5]] {
			continue
		}
		aliases = append(aliases, c29Alias{name, src.repl, m[1], true})
		byName[name] = c29Alias{name, src.repl, m[1], true}
	}
	aliases = c29ValidAliases(aliases, plain, compound)
	if len(aliases) == 0 {
		return code
	}
	type edit struct {
		start, end int
		repl       string
	}
	var edits []edit
	for _, a := range aliases {
		re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(a.name) + `\b`)
		for _, m := range re.FindAllStringIndex(code, -1) {
			if m[0] < a.from || c29InSpans(spans, m[0]) {
				continue
			}
			if p := c29PrevNonSpace(code, m[0]); p >= 0 &&
				code[p] == '.' {
				continue
			}
			j := c29SkipSpace(code, m[1])
			if j < len(code) && (code[j] == '(' || code[j] == '.' ||
				code[j] == '[' ||
				(code[j] == '?' && j+1 < len(code) && code[j+1] == '.')) {
				edits = append(edits, edit{m[0], m[1], a.repl})
			}
		}
	}
	sort.Slice(edits, func(a, b int) bool { return edits[a].start > edits[b].start })
	for _, e := range edits {
		code = code[:e.start] + e.repl + code[e.end:]
	}
	return code
}
