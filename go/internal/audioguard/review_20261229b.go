package audioguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Second-pass normalisation (2026-12-29b): spellings a
// browser executes identically to the direct shapes the
// scanner already inventories are folded to those shapes
// before matching — a named frame (frames.chat /
// frames['chat'], a child window exactly as frames[0]
// is) to frames[0], Reflect.get(obj, 'prop') to
// obj.prop, a literal string-eval body (eval /
// immediately-invoked Function / setTimeout /
// setInterval) to the code it runs, and an alias chain
// (a copy of a tracked platform alias, including a
// destructured one) to the platform expression it holds.
// Shadowed names (a locally bound frames / Reflect /
// eval / setTimeout), member lookalikes (foo.eval,
// foo.frames.chat) and reassigned aliases are left
// byte-identical, so they stay inert.

var (
	review29bPlaceholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	review29bIdentRe       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	review29bNamedFrameRe  = regexp.MustCompile(
		`\bframes\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*(\x01[0-9]+\x02)\s*\])\s*\.\s*` +
			`(navigator|AudioContext|OfflineAudioContext|webkitAudioContext|BroadcastChannel|IdleDetector|Reflect|eval|Function|setTimeout|setInterval|addEventListener|ongamepadconnected|ongamepaddisconnected|frames|window|self|globalThis|top|parent|opener)\b`)
	review29bReflectGetRe = regexp.MustCompile(
		`((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?Reflect\s*\.\s*get\s*\(\s*` +
			`([A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*)\s*,\s*` +
			`(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*|\x01[0-9]+\x02|[0-9]+|\{[^{}]*\}))?\s*\)`)
	review29bEvalCallRe = regexp.MustCompile(
		`(?:\(\s*(?:0|void\s+0)\s*,\s*(eval)\s*\)|((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(eval|Function|setTimeout|setInterval))\s*\(`)
	review29bBindRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\(?\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*\)*)`)
	review29bDestructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(\(?\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*\)*)`)
	review29bQualifierTailRe = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9_$.])((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)+$`)
	review29bRootRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
)

// review29bBareMethodAliasCounts mirrors this guard's
// existing extracted-method semantics: whether a bare
// call of an extracted method alias inventories.
const review29bBareMethodAliasCounts = false

var review29bPlatformRoots = map[string]bool{
	"navigator": true, "window": true, "globalThis": true,
	"self": true, "top": true, "parent": true, "frames": true,
	"opener": true, "AudioContext": true,
	"OfflineAudioContext": true, "webkitAudioContext": true,
	"BroadcastChannel": true, "IdleDetector": true,
	"Reflect": true, "eval": true, "Function": true,
	"setTimeout": true, "setInterval": true,
	"Bluetooth": true, "BatteryManager": true,
	"document": true,
}

var (
	review29bShadowMu    sync.Mutex
	review29bShadowCache = map[string]*regexp.Regexp{}
)

// review29bShadowed reports whether name is locally bound
// (declaration, parameter, import, catch or destructured
// binding) anywhere in the snippet, so a bare use is not
// the platform global.
func review29bShadowed(code, name string) bool {
	review29bShadowMu.Lock()
	re, ok := review29bShadowCache[name]
	if !ok {
		q := regexp.QuoteMeta(name)
		re = regexcache.MustCompile(
			`\b(?:const|let|var|function|class)\s+` + q + `\b` +
				`|\bimport\s+(?:\{[^}]*\b` + q + `\b|` + q + `\b)` +
				`|\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
				`|\([^()]*\b` + q + `\b[^()]*\)\s*=>|\b` + q + `\s*=>` +
				`|\bcatch\s*\(\s*` + q + `\b` +
				`|\b(?:const|let|var)\s*\{[^}]*\b` + q + `\s*(?:[,}=])` +
				`|\b(?:const|let|var)\s*\[[^\]]*\b` + q + `\s*(?:[,=\]])`)
		review29bShadowCache[name] = re
	}
	review29bShadowMu.Unlock()
	return re.MatchString(code)
}

// review29bBoundaryBefore reports whether a match at i is
// not glued to a preceding identifier or dot.
func review29bBoundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !(c == '_' || c == '$' || c == '.' ||
		c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= 0x80)
}

// review29bLiteralText joins a placeholder (or literal
// concatenation) to its decoded value.
func review29bLiteralText(literals []string, expr string) (string, bool) {
	out := ""
	for _, p := range review29bPlaceholderRe.FindAllStringSubmatch(expr, -1) {
		n, err := strconv.Atoi(p[1])
		if err != nil {
			return "", false
		}
		v, ok := review29bLiteralAt(literals, n)
		if !ok {
			return "", false
		}
		out += v
	}
	return out, true
}

func review29bNormalize(code string, literals []string) (string, []string) {
	for range 6 {
		before := code
		code = review30Normalize(code, literals)
		code = review29cNormalize(code, literals)
		code = review29bNamedFrames(code, literals)
		code = review29bReflectGet(code, literals)
		code, literals = review29bStringEval(code, literals)
		code = review29bAliasChains(code, literals)
		if code == before || len(code) > 512*1024 {
			break
		}
	}
	return code, literals
}

// review29bNamedFrames folds frames.<name>.<api> (and the
// bracket spelling, when the lexer left it) to
// frames[0].<api>: a named frame is a child window.
func review29bNamedFrames(code string, literals []string) string {
	matches := review29bNamedFrameRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		start := m[0]
		if m[2] >= 0 { // bracket spelling: name must be an identifier literal
			name, ok := review29bLiteralText(literals, code[m[2]:m[3]])
			if !ok || !review29bIdentRe.MatchString(name) {
				continue
			}
		}
		if review29bBoundaryBefore(code, m[0]) {
			if review29bShadowed(code, "frames") {
				continue
			}
		} else {
			// Qualified: window.frames.chat, top.frames.chat,
			// frames[0].frames.chat — the qualifier chain must
			// be global-object spellings only, unshadowed.
			loc := review29bQualifierTailRe.FindStringSubmatchIndex(code[:m[0]])
			if loc == nil {
				continue
			}
			root := review29bRootRe.FindString(code[loc[2]:loc[3]])
			if review29bShadowed(code, root) {
				continue
			}
			// Fold the whole chain to frames[0]: some
			// patterns accept only one qualifier.
			start = loc[2]
		}
		out.WriteString(code[last:start])
		switch api := code[m[4]:m[5]]; api {
		case "window", "self", "globalThis":
			out.WriteString("frames[0]") // the child window itself
		case "top", "parent", "opener":
			out.WriteString(api)
		default:
			out.WriteString("frames[0].")
			out.WriteString(api)
		}
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// review29bReflectGet folds Reflect.get(obj, 'prop') to
// obj.prop (bare or global-qualified Reflect only).
func review29bReflectGet(code string, literals []string) string {
	matches := review29bReflectGetRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		if m[2] >= 0 {
			root := review29bRootRe.FindString(code[m[2]:m[3]])
			if review29bShadowed(code, root) {
				continue
			}
		} else if review29bShadowed(code, "Reflect") {
			continue
		}
		name, ok := review29bLiteralText(literals, code[m[6]:m[7]])
		if !ok || !review29bIdentRe.MatchString(name) {
			continue
		}
		expr := strings.Join(strings.Fields(code[m[4]:m[5]]), "")
		out.WriteString(code[last:m[0]])
		out.WriteString(expr)
		out.WriteString(".")
		out.WriteString(name)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// review29bStringEval expands a literal string-eval body
// to the code it runs, appended after the call (the call
// itself becomes (0)); the body's literals are lexed and
// merged into the table with shifted placeholders.
func review29bStringEval(code string, literals []string) (string, []string) {
	matches := review29bEvalCallRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code, literals
	}
	type expansion struct {
		start, end int
		inner      string
		params     map[string]string
	}
	var expansions []expansion
	for _, m := range matches {
		if !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		name := ""
		qualified := false
		switch {
		case m[2] >= 0: // (0, eval)(
			name = code[m[2]:m[3]]
		default:
			name = code[m[6]:m[7]]
			if m[4] >= 0 {
				qualified = true
				root := review29bRootRe.FindString(code[m[4]:m[5]])
				if review29bShadowed(code, root) {
					continue
				}
			}
		}
		if !qualified && review29bShadowed(code, name) {
			continue
		}
		// Parse literal argument(s) after the '('.
		pos := m[1]
		var args []string
		ok := true
		for {
			pos = review29bSkipSpace(code, pos)
			arg, next, good := review29bLiteralArg(code, literals, pos)
			if !good {
				ok = false
				break
			}
			args = append(args, arg)
			pos = review29bSkipSpace(code, next)
			if pos < len(code) && code[pos] == ',' {
				if name == "Function" {
					pos++
					continue
				}
				// eval/setTimeout/setInterval: extra
				// arguments do not change the body.
				end, good := review29bMatchingParen(code, m[1]-1)
				if !good {
					ok = false
					break
				}
				pos = end
				break
			}
			if pos < len(code) && code[pos] == ')' {
				pos++
				break
			}
			ok = false
			break
		}
		if !ok || len(args) == 0 {
			continue
		}
		inner := args[0]
		var params map[string]string
		if name == "Function" {
			// The body is the last argument, and only an
			// immediately-invoked Function runs it.
			inner = args[len(args)-1]
			rest := review29bSkipSpace(code, pos)
			invoked := rest < len(code) && code[rest] == '(' ||
				strings.HasPrefix(code[rest:], ".call(") ||
				strings.HasPrefix(code[rest:], ".apply(")
			if !invoked {
				continue
			}
			// Function("AC", body)(AudioContext): the
			// parameter names bind the invocation
			// arguments inside the body (2026-12-31
			// lane E wave 6).
			if len(args) > 1 && rest < len(code) && code[rest] == '(' {
				if end, good := review29bMatchingParen(code, rest); good {
					invokedArgs := laneESplitTopLevel(code[rest+1 : end-1])
					var names []string
					for _, part := range args[:len(args)-1] {
						for _, param := range strings.Split(part, ",") {
							names = append(names, strings.TrimSpace(param))
						}
					}
					params = map[string]string{}
					for i, param := range names {
						if !review29bIdentRe.MatchString(param) ||
							i >= len(invokedArgs) {
							continue
						}
						expr := strings.TrimSpace(invokedArgs[i])
						if !laneEMemberFullRe.MatchString(expr) &&
							!laneESimpleFullRe.MatchString(expr) {
							expr = "0" // opaque fake argument
						}
						params[param] = expr
					}
				}
			}
		}
		if len(inner) == 0 || len(inner) > 64*1024 {
			continue
		}
		expansions = append(expansions, expansion{m[0], pos, inner, params})
	}
	if len(expansions) == 0 {
		return code, literals
	}
	var out strings.Builder
	last := 0
	var appended []string
	for _, e := range expansions {
		if e.start < last {
			continue // nested inside an earlier expansion
		}
		out.WriteString(code[last:e.start])
		out.WriteString("(0)")
		last = e.end
		innerCode, innerLiterals := lexJS(e.inner)
		for param, expr := range e.params {
			paramRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(param) + `\b`)
			innerCode = paramRe.ReplaceAllString(innerCode, "("+expr+")")
		}
		offset := len(literals)
		innerCode = review29bPlaceholderRe.ReplaceAllStringFunc(innerCode,
			func(p string) string {
				n, err := strconv.Atoi(p[1 : len(p)-1])
				if err != nil {
					return p
				}
				return "\x01" + strconv.Itoa(n+offset) + "\x02"
			})
		literals = append(literals, innerLiterals...)
		appended = append(appended, innerCode)
	}
	out.WriteString(code[last:])
	for _, inner := range appended {
		out.WriteString(";\n")
		out.WriteString(inner)
		out.WriteString(";")
	}
	return out.String(), literals
}

func review29bSkipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r') {
		i++
	}
	return i
}

// review29bLiteralArg parses a placeholder concatenation
// at pos, returning its decoded value and end index.
func review29bLiteralArg(code string, literals []string, pos int) (string, int, bool) {
	value := ""
	for {
		loc := review29bPlaceholderRe.FindStringSubmatchIndex(code[pos:])
		if loc == nil || loc[0] != 0 {
			return "", pos, false
		}
		n, err := strconv.Atoi(code[pos+loc[2] : pos+loc[3]])
		if err != nil {
			return "", pos, false
		}
		v, ok := review29bLiteralAt(literals, n)
		if !ok {
			return "", pos, false
		}
		value += v
		pos += loc[1]
		next := review29bSkipSpace(code, pos)
		if next < len(code) && code[next] == '+' {
			pos = review29bSkipSpace(code, next+1)
			continue
		}
		return value, pos, true
	}
}

// review29bMatchingParen returns the index just past the
// ')' matching the '(' at open.
func review29bMatchingParen(code string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

type review29bAlias struct {
	expr string
	end  int // index just past the binding
}

// review29bAliasChains substitutes a tracked alias (a
// declaration bound to a platform expression, a copy of
// an earlier tracked alias, or a destructured platform
// member) at its later uses, so a chain of copies
// inventories exactly as the platform expression does.
// A reassigned, redeclared or parameter-bound name is
// never substituted.
func review29bAliasChains(code string, literals []string) string {
	type binding struct {
		name string
		rhs  string
		at   int
		end  int
	}
	var bindings []binding
	collect := func(name, rhs string, at, end int) {
		if review29bPlatformRoots[name] || len(bindings) >= 64 {
			return
		}
		// The RHS must end the declarator: a following
		// call/member/operator binds something else.
		rest := end
		for rest < len(code) && (code[rest] == ' ' || code[rest] == '\t') {
			rest++
		}
		if rest < len(code) {
			switch code[rest] {
			case ';', ',', ')', '}', '\n', '\r':
			default:
				return
			}
		}
		bindings = append(bindings, binding{name, rhs, at, end})
	}
	for _, m := range review29bBindRe.FindAllStringSubmatchIndex(code, -1) {
		if review29bBoundaryBefore(code, m[0]) {
			collect(code[m[2]:m[3]], code[m[4]:m[5]], m[0], m[1])
		}
	}
	for _, m := range review29bDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		src := code[m[4]:m[5]]
		for _, prop := range strings.Split(code[m[2]:m[3]], ",") {
			prop = strings.TrimSpace(prop)
			if prop == "" || strings.HasPrefix(prop, "...") {
				continue
			}
			key, name := prop, ""
			if i := strings.Index(prop, ":"); i >= 0 {
				key, name = strings.TrimSpace(prop[:i]), strings.TrimSpace(prop[i+1:])
			}
			if i := strings.Index(name, "="); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
			if name == "" {
				name = key
				if i := strings.Index(name, "="); i >= 0 {
					name = strings.TrimSpace(name[:i])
				}
			}
			if loc := review29bPlaceholderRe.FindStringSubmatchIndex(key); loc != nil && loc[0] == 0 && loc[1] == len(key) {
				v, ok := review29bLiteralText(literals, key)
				if !ok {
					continue
				}
				key = v
			}
			if !review29bIdentRe.MatchString(key) || !review29bIdentRe.MatchString(name) {
				continue
			}
			collect(name, src+"."+key, m[0], m[1])
		}
	}
	if len(bindings) == 0 {
		return code
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].at < bindings[j].at })
	counts := map[string]int{}
	for _, b := range bindings {
		counts[b.name]++
	}
	tracked := map[string]review29bAlias{}
	for _, b := range bindings {
		if counts[b.name] != 1 || review29bReassigned(code, b.name, b.at, b.end) {
			continue
		}
		expr := strings.Join(strings.Fields(b.rhs), "")
		expr = strings.Trim(expr, "()")
		root := review29bRootRe.FindString(expr)
		switch {
		case review29bPlatformRoots[root]:
			tracked[b.name] = review29bAlias{expr, b.end}
		default:
			if prev, ok := tracked[root]; ok && prev.end <= b.at {
				tracked[b.name] = review29bAlias{prev.expr + expr[len(root):], b.end}
			}
		}
	}
	if len(tracked) == 0 {
		return code
	}
	type replacement struct {
		start, end int
		text       string
	}
	var replacements []replacement
	reassignedCache := map[string]bool{}
	assignTailRe := regexcache.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*$`)
	for name, alias := range tracked {
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] < alias.end {
				continue
			}
			prev := m[0] - 1
			for prev >= 0 && (code[prev] == ' ' || code[prev] == '\t') {
				prev--
			}
			if prev >= 0 && code[prev] == '.' {
				continue // property name
			}
			next := review29bSkipSpace(code, m[1])
			if !review29bBareMethodAliasCounts && strings.Contains(alias.expr, ".") &&
				next < len(code) && (code[next] == '(' || code[next] == '\x01') &&
				!review29bPrevWordIs(code, prev, "new") {
				continue // bare extracted-method call stays inert here
			}
			if next < len(code) && code[next] == ':' &&
				prev >= 0 && (code[prev] == '{' || code[prev] == ',') {
				continue // object key
			}
			if prev >= 0 && (code[prev] == '{' || code[prev] == ',') &&
				next < len(code) && (code[next] == '}' || code[next] == ',') {
				continue // shorthand property
			}
			// Substituting into the RHS of a binding that
			// is later reassigned would manufacture a
			// direct platform binding downstream alias
			// tracking cannot invalidate.
			if loc := assignTailRe.FindStringSubmatchIndex(code[:m[0]]); loc != nil {
				lhs := code[loc[2]:loc[3]]
				if lhs != name {
					bad, seen := reassignedCache[lhs]
					if !seen {
						bad = review29bReassigned(code, lhs, -1, -1)
						reassignedCache[lhs] = bad
					}
					if bad {
						continue
					}
				}
			}
			replacements = append(replacements, replacement{m[0], m[1], alias.expr})
		}
	}
	if len(replacements) == 0 {
		return code
	}
	sort.Slice(replacements, func(i, j int) bool { return replacements[i].start < replacements[j].start })
	var out strings.Builder
	last := 0
	for _, r := range replacements {
		if r.start < last {
			continue
		}
		out.WriteString(code[last:r.start])
		out.WriteString(r.text)
		last = r.end
	}
	out.WriteString(code[last:])
	return out.String()
}

// review29bPrevWordIs reports whether the word ending at
// index prev (inclusive) is word.
func review29bPrevWordIs(code string, prev int, word string) bool {
	if prev < len(word)-1 || code[prev-len(word)+1:prev+1] != word {
		return false
	}
	return review29bBoundaryBefore(code, prev-len(word)+1)
}

// review29bReassigned reports whether name is rebound
// anywhere besides its single tracked declaration:
// assignment, compound/update, for-of/in, destructuring
// assignment, or a parameter/function/import binding.
func review29bReassigned(code, name string, declAt, declEnd int) bool {
	q := regexp.QuoteMeta(name)
	assignRe := regexcache.MustCompile(`\b` + q + `\s*(?:=|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|\+\+|--)`)
	// The declaration itself is the one allowed match;
	// == and => are not assignments.
	assigns := 0
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] >= declAt && m[1] <= declEnd {
			continue // the tracked declaration itself
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') &&
			code[m[1]-1] == '=' {
			continue
		}
		assigns++
	}
	if assigns > 1 || declAt >= 0 && assigns > 0 {
		return true
	}
	other := regexcache.MustCompile(
		`(?:\+\+|--)\s*` + q + `\b` +
			`|\bfor\s*\(\s*` + q + `\s+(?:of|in)\b` +
			`|\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
			`|\([^()]*\b` + q + `\b[^()]*\)\s*=>|\b` + q + `\s*=>` +
			`|\b(?:function|class|import|catch)\s*\(?\s*` + q + `\b` +
			`|\bimport\s*\{[^}]*\b` + q + `\b` +
			`|\[[^\]]*\b` + q + `\s*\]\s*=` +
			`|\{[^}]*:\s*` + q + `\s*\}\s*=` +
			`|\{(?:[^}]*,)?\s*` + q + `\s*(?:=[^}]*)?\}\s*=` +
			`|\{[^}]*\b` + q + `\s*,[^}]*\}\s*=`)
	for _, m := range other.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] < declEnd && m[1] > declAt {
			continue // the tracked declaration itself
		}
		return true
	}
	return false
}

func review29bLiteralAt(literals []string, n int) (string, bool) {
	if n < 0 || n >= len(literals) {
		return "", false
	}
	return literals[n], true
}
