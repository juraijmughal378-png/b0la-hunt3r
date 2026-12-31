package protocolhandlerguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Review 2026-12-29c (third pass): indirect proven
// bindings reach the same API as the direct form, so
// normalizeF rewrites them to the spellings the earlier
// passes judge, before those passes run: a parenthesised,
// comma or assignment receiver ((navigator).…, (0,
// navigator).…, (n = navigator).…), an array-index alias
// ([foo, navigator][1]), an object-property alias
// (const o = {n: navigator}; o.n.… or const {n} = o), an
// IIFE parameter/return (((n) => n.…)(navigator),
// (() => navigator)().…), a destructured or nested
// Reflect.get (const {get} = Reflect; get(…),
// Reflect.get(Reflect.get(…), …), Reflect.get over the
// frames object), a computed key built by ternary, join,
// concat or String, a destructured literal key/object/
// array binding, and a named frame whose name is itself a
// judged property (frames.navigator.navigator.…). A
// lookalike or mutated alias, the wrong array element, a
// get taken from a lookalike or a shadowed Reflect, a key
// that resolves elsewhere and a member frames chain are
// never rewritten to a global.
func normalizeF(code string, literals []string) string {
	for i := 0; i < 2; i++ {
		next := foldLiteralDestructureF(code, literals)
		next = foldObjectAliasF(next)
		next = foldArrayIndexF(next)
		next = foldIIFEF(next)
		next = foldParenF(next)
		next = foldReflectF(next, literals)
		next = foldComputedKeyF(next, literals)
		next = foldFrameKnownF(next)
		next = foldGlobalChainF(next)
		if next == code {
			break
		}
		code = next
	}
	return code
}

// matchingDelimF returns the index of the delimiter
// closing the one at i, or -1. Literal placeholders hold
// no delimiters, so a plain depth count is exact.
func matchingDelimF(s string, i int, open, close byte) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

func prevNonSpaceF(s string, i int) (byte, int) {
	for j := i - 1; j >= 0; j-- {
		if s[j] != ' ' && s[j] != '\t' && s[j] != '\n' {
			return s[j], j
		}
	}
	return 0, -1
}

func nextNonSpaceF(s string, i int) (byte, int) {
	for j := i; j < len(s); j++ {
		if s[j] != ' ' && s[j] != '\t' && s[j] != '\n' {
			return s[j], j
		}
	}
	return 0, -1
}

// stripOuterParensF removes parentheses wrapping the
// whole expression.
func stripOuterParensF(expr string) string {
	expr = strings.TrimSpace(expr)
	for len(expr) >= 2 && expr[0] == '(' &&
		matchingDelimF(expr, 0, '(', ')') == len(expr)-1 {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	return expr
}

// splitTopOpF splits expr on a top-level operator.
func splitTopOpF(expr, op string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth == 0 && strings.HasPrefix(expr[i:], op) {
				// Not part of a longer operator.
				if op == "+" && i+1 < len(expr) &&
					(expr[i+1] == '+' || expr[i+1] == '=') {
					continue
				}
				parts = append(parts, expr[start:i])
				start = i + len(op)
				i += len(op) - 1
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return append(parts, expr[start:])
}

// literalTruthF evaluates a literal condition's truthiness.
func literalTruthF(expr string, literals []string) (bool, bool) {
	expr = stripOuterParensF(expr)
	switch expr {
	case "true":
		return true, true
	case "false", "null", "undefined", "0", "0.0", "NaN":
		return false, true
	}
	if n, err := strconv.ParseFloat(expr, 64); err == nil {
		return n != 0, true
	}
	if strings.HasPrefix(expr, "\x01") {
		if v, ok := evalStringF(expr, "", literals); ok {
			return v != "", true
		}
	}
	return false, false
}

// evalStringF evaluates a provably literal string
// expression: a placeholder, a string-alias name, a
// +-concatenation, .concat(…), String(…), an array
// .join(…), a literal-condition ternary or ||/&&, or an
// array-wrapped form. Anything else is not proven.
func evalStringF(expr, code string, literals []string) (string, bool) {
	expr = stripOuterParensF(expr)
	if expr == "" {
		return "", false
	}
	// Ternary with a literal condition.
	if parts := splitTernaryF(expr); parts != nil {
		truth, ok := literalTruthF(parts[0], literals)
		if !ok {
			return "", false
		}
		if truth {
			return evalStringF(parts[1], code, literals)
		}
		return evalStringF(parts[2], code, literals)
	}
	for _, op := range []string{"||", "&&"} {
		if parts := splitTopOpF(expr, op); len(parts) == 2 {
			truth, ok := literalTruthF(parts[0], literals)
			if !ok {
				// A literal string left side is
				// truthy when non-empty.
				if v, vok := evalStringF(parts[0], code, literals); vok {
					truth, ok = v != "", true
				}
			}
			if !ok {
				return "", false
			}
			if (op == "||") == truth {
				return evalStringF(parts[0], code, literals)
			}
			return evalStringF(parts[1], code, literals)
		}
	}
	if parts := splitTopOpF(expr, "+"); parts != nil {
		var b strings.Builder
		for _, p := range parts {
			v, ok := evalStringF(p, code, literals)
			if !ok {
				return "", false
			}
			b.WriteString(v)
		}
		return b.String(), true
	}
	if strings.HasPrefix(expr, "\x01") && strings.HasSuffix(expr, "\x02") {
		n, err := strconv.Atoi(expr[1 : len(expr)-1])
		if err != nil || n < 0 || n >= len(literals) {
			return "", false
		}
		return literals[n], true
	}
	if identOnlyReE.MatchString(expr) {
		if code == "" {
			return "", false
		}
		v, ok := stringAliasesE(code, literals)[expr]
		return v, ok
	}
	// String(expr)
	if strings.HasPrefix(expr, "String(") &&
		matchingDelimF(expr, 6, '(', ')') == len(expr)-1 {
		return evalStringF(expr[7:len(expr)-1], code, literals)
	}
	// [a, b].join(sep) and [expr] (array-wrapped key).
	if expr[0] == '[' {
		close := matchingDelimF(expr, 0, '[', ']')
		if close < 0 {
			return "", false
		}
		rest := strings.TrimSpace(expr[close+1:])
		elems := splitTopLevelE(expr[1:close])
		if rest == "" {
			if len(elems) == 1 {
				return evalStringF(elems[0], code, literals)
			}
			return "", false
		}
		if strings.HasPrefix(rest, ".join(") &&
			matchingDelimF(rest, 5, '(', ')') == len(rest)-1 {
			sep := ","
			if arg := strings.TrimSpace(rest[6 : len(rest)-1]); arg != "" {
				v, ok := evalStringF(arg, code, literals)
				if !ok {
					return "", false
				}
				sep = v
			}
			vals := make([]string, 0, len(elems))
			for _, e := range elems {
				v, ok := evalStringF(e, code, literals)
				if !ok {
					return "", false
				}
				vals = append(vals, v)
			}
			return strings.Join(vals, sep), true
		}
		return "", false
	}
	// receiver.concat(args)
	if i := strings.LastIndex(expr, ".concat("); i > 0 &&
		matchingDelimF(expr, i+7, '(', ')') == len(expr)-1 {
		base, ok := evalStringF(expr[:i], code, literals)
		if !ok {
			return "", false
		}
		var b strings.Builder
		b.WriteString(base)
		for _, arg := range splitTopLevelE(expr[i+8 : len(expr)-1]) {
			v, ok := evalStringF(arg, code, literals)
			if !ok {
				return "", false
			}
			b.WriteString(v)
		}
		return b.String(), true
	}
	return "", false
}

// splitTernaryF splits cond ? a : b at the top level.
func splitTernaryF(expr string) []string {
	depth := 0
	q := -1
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?':
			if depth == 0 && q < 0 {
				if i+1 < len(expr) &&
					(expr[i+1] == '.' || expr[i+1] == '?') {
					continue
				}
				q = i
			}
		case ':':
			if depth == 0 && q >= 0 {
				return []string{expr[:q], expr[q+1 : i], expr[i+1:]}
			}
		}
	}
	return nil
}

// foldComputedKeyF folds a computed member whose key is a
// provably literal string expression to dot form.
func foldComputedKeyF(code string, literals []string) string {
	if !strings.Contains(code, "[") {
		return code
	}
	for i := 0; i < len(code); i++ {
		if code[i] != '[' {
			continue
		}
		prev, _ := prevNonSpaceF(code, i)
		if !(isIdentByte(prev) || prev == ')' || prev == ']' ||
			prev == 0x02) {
			continue
		}
		close := matchingDelimF(code, i, '[', ']')
		if close < 0 {
			continue
		}
		prop, ok := evalStringF(code[i+1:close], code, literals)
		if !ok || !identOnlyReE.MatchString(prop) {
			continue
		}
		code = code[:i] + "." + prop + code[close+1:]
		i = -1
	}
	return code
}

// reflectGetNamesF collects names proven to hold
// Reflect.get: destructured from Reflect (or a chain
// alias of such a name), never reassigned or shadowed.
func reflectGetNamesF(code string) map[string]bool {
	names := map[string]bool{}
	re := regexcache.MustCompile(
		`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*` +
			`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\b`)
	for _, m := range re.FindAllStringSubmatch(code, -1) {
		for _, entry := range strings.Split(m[1], ",") {
			entry = strings.TrimSpace(entry)
			prop, alias := entry, entry
			if j := strings.Index(entry, ":"); j >= 0 {
				prop = strings.TrimSpace(entry[:j])
				alias = strings.TrimSpace(entry[j+1:])
			}
			if prop == "get" && identOnlyReE.MatchString(alias) &&
				assignedCountE(code, alias) == 0 &&
				!paramShadowedE(code, alias) {
				names[alias] = true
			}
		}
	}
	// Chain aliases of a proven get name.
	for changed := true; changed; {
		changed = false
		for _, m := range assignHeadReE.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[4]:m[5]]
			if names[name] || assignedCountE(code, name) != 1 ||
				paramShadowedE(code, name) {
				continue
			}
			rest := strings.TrimSpace(code[m[1]:])
			end := strings.IndexAny(rest, ";,)\n]}")
			if end >= 0 {
				rest = strings.TrimSpace(rest[:end])
			}
			if names[rest] {
				names[name] = true
				changed = true
			}
		}
	}
	return names
}

// foldReflectF folds Reflect.get(obj, key) -- including a
// destructured get name, a nested get (inner first) and
// a get over the frames object -- to obj.prop.
func foldReflectF(code string, literals []string) string {
	if !strings.Contains(code, "Reflect") ||
		headShadowedE(code, "Reflect") {
		return code
	}
	getNames := reflectGetNamesF(code)
	pattern := `(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*\.\s*get`
	if len(getNames) > 0 {
		var alts []string
		for n := range getNames {
			alts = append(alts, regexp.QuoteMeta(n))
		}
		sort.Strings(alts)
		pattern += `|` + strings.Join(alts, "|")
	}
	re := regexcache.MustCompile(`(?:` + pattern + `)\s*\(`)
	for restart := 0; restart < 64; restart++ {
		folded := false
		for _, m := range re.FindAllStringIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			open := m[1] - 1
			close := matchingDelimF(code, open, '(', ')')
			if close < 0 {
				continue
			}
			args := splitTopLevelE(code[open+1 : close])
			if len(args) < 2 {
				continue
			}
			obj := stripOuterParensF(args[0])
			if !chainOnlyReE.MatchString(obj) {
				continue // nested get folds first
			}
			prop, ok := evalStringF(args[1], code, literals)
			if !ok || !identOnlyReE.MatchString(prop) {
				continue
			}
			// A get over the frames object keeps the
			// frames spelling so the named-frame fold
			// judges it; other frame prefixes fold.
			base := obj
			if obj != "frames" && !strings.HasSuffix(obj, ".frames") {
				base = normalizeChainE(code, obj)
			}
			repl := base + "." + prop
			if prop == "share" || prop == "canShare" {
				prev, _ := prevNonSpaceF(code, m[0])
				next, _ := nextNonSpaceF(code, close+1)
				if (prev == 0 || prev == ';' || prev == '{' ||
					prev == '}' || prev == '(') &&
					next != '(' && next != '.' && next != '[' {
					repl += "()"
				}
			}
			code = code[:m[0]] + repl + code[close+1:]
			folded = true
			break
		}
		if !folded {
			break
		}
	}
	return code
}

// foldFrameKnownF folds frames.<name>.<prop> where the
// frame name is itself a judged property: what follows
// the name is the judged property of that frame's window.
var frameKnownReF = func() *regexp.Regexp {
	var props []string
	for p := range knownPropE {
		props = append(props, p)
	}
	sort.Slice(props, func(i, j int) bool {
		if len(props[i]) != len(props[j]) {
			return len(props[i]) > len(props[j])
		}
		return props[i] < props[j]
	})
	alt := strings.Join(props, "|")
	return regexcache.MustCompile(
		`\b((?:window|globalThis|self|top|parent|opener)\s*\.\s*)?frames\s*\.\s*(?:` +
			alt + `)\s*\.\s*(` + alt +
			`|top|parent|frames|opener)\b`)
}()

func foldFrameKnownF(code string) string {
	if !strings.Contains(code, "frames") ||
		headShadowedE(code, "frames") {
		return code
	}
	re := frameKnownReF
	for restart := 0; restart < 16; restart++ {
		folded := false
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if m[2] >= 0 {
				head := strings.TrimSpace(
					strings.TrimSuffix(code[m[2]:m[3]], "."))
				if headShadowedE(code, head) {
					continue
				}
			}
			code = code[:m[0]] + "window." +
				code[m[4]:m[5]] + code[m[1]:]
			folded = true
			break
		}
		if !folded {
			break
		}
	}
	return code
}

// foldParenF unwraps a parenthesised, comma or assignment
// receiver: (chain).…, (0, chain).…, (n = chain).… and
// the same before a call or index.
func foldParenF(code string) string {
	if !strings.Contains(code, "(") {
		return code
	}
	keywords := map[string]bool{
		"new": true, "return": true, "typeof": true,
		"void": true, "delete": true, "await": true,
		"yield": true, "case": true, "in": true,
		"of": true, "instanceof": true, "do": true,
		"else": true,
	}
	for i := 0; i < len(code); i++ {
		if code[i] != '(' {
			continue
		}
		prev, pi := prevNonSpaceF(code, i)
		if isIdentByte(prev) {
			j := pi
			for j >= 0 && isIdentByte(code[j]) {
				j--
			}
			if !keywords[code[j+1:pi+1]] {
				continue // a call's argument list
			}
		} else if prev == ')' || prev == ']' || prev == '.' ||
			prev == 0x02 {
			continue
		}
		close := matchingDelimF(code, i, '(', ')')
		if close < 0 {
			continue
		}
		next, _ := nextNonSpaceF(code, close+1)
		if next != '.' && next != '(' && next != '[' {
			continue
		}
		inner := strings.TrimSpace(code[i+1 : close])
		repl := ""
		if chainOnlyReE.MatchString(inner) {
			repl = inner
		} else if parts := splitTopLevelE(inner); len(parts) > 1 {
			last := strings.TrimSpace(parts[len(parts)-1])
			if chainOnlyReE.MatchString(last) {
				repl = last // comma receiver
			}
		}
		if repl == "" {
			if m := regexcache.MustCompile(`^` + identE +
				`\s*=\s*(` + chainE + `)$`).
				FindStringSubmatch(inner); m != nil {
				repl = m[1] // assignment receiver
			}
		}
		if repl == "" {
			continue
		}
		code = code[:i] + repl + code[close+1:]
		i = -1
	}
	return code
}

// foldArrayIndexF folds [a, b][1] to the indexed element
// when it is a member chain.
func foldArrayIndexF(code string) string {
	if !strings.Contains(code, "][") {
		return code
	}
	for i := 0; i < len(code); i++ {
		if code[i] != '[' {
			continue
		}
		prev, _ := prevNonSpaceF(code, i)
		if isIdentByte(prev) || prev == ')' || prev == ']' ||
			prev == '.' || prev == 0x02 {
			continue // a member index, not a literal
		}
		close := matchingDelimF(code, i, '[', ']')
		if close < 0 {
			continue
		}
		rest := code[close+1:]
		m := regexcache.MustCompile(`^\s*\[\s*([0-9]+)\s*\]`).
			FindStringSubmatchIndex(rest)
		if m == nil {
			continue
		}
		idx, err := strconv.Atoi(rest[m[2]:m[3]])
		elems := splitTopLevelE(code[i+1 : close])
		if err != nil || idx < 0 || idx >= len(elems) {
			continue
		}
		elem := stripOuterParensF(elems[idx])
		if !chainOnlyReE.MatchString(elem) {
			continue
		}
		code = code[:i] + elem + rest[m[1]:]
		i = -1
	}
	return code
}

// foldLiteralDestructureF rewrites a destructuring of a
// literal object/array whose values are chains or string
// placeholders into plain bindings, so the alias and
// string-alias logic judges them: const {k} = {k: 'x'}
// and const [k] = ['x'] become const k = 'x'.
func foldLiteralDestructureF(code string, literals []string) string {
	if !strings.Contains(code, "=") ||
		(!strings.Contains(code, "{") && !strings.Contains(code, "[")) {
		return code
	}
	objRe := regexcache.MustCompile(
		`\b(const|let|var)\s*\{([^{}]*)\}\s*=\s*\{`)
	for restart := 0; restart < 16; restart++ {
		folded := false
		for _, m := range objRe.FindAllStringSubmatchIndex(code, -1) {
			open := m[1] - 1
			close := matchingDelimF(code, open, '{', '}')
			if close < 0 {
				continue
			}
			values := map[string]string{}
			ok := true
			for _, entry := range splitTopLevelE(code[open+1 : close]) {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					continue
				}
				key, val := entry, entry
				if j := strings.Index(entry, ":"); j >= 0 {
					key = strings.TrimSpace(entry[:j])
					val = strings.TrimSpace(entry[j+1:])
				}
				key = strings.Trim(key, "\x01\x02")
				if !identOnlyReE.MatchString(key) ||
					!chainOrPlaceholderF(val) {
					ok = false
					break
				}
				values[key] = val
			}
			if !ok {
				continue
			}
			var binds []string
			for _, entry := range strings.Split(code[m[4]:m[5]], ",") {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					continue
				}
				prop, alias := entry, entry
				if j := strings.Index(entry, ":"); j >= 0 {
					prop = strings.TrimSpace(entry[:j])
					alias = strings.TrimSpace(entry[j+1:])
				}
				val, seen := values[prop]
				if !seen || !identOnlyReE.MatchString(alias) {
					ok = false
					break
				}
				binds = append(binds, alias+"="+val)
			}
			if !ok || len(binds) == 0 {
				continue
			}
			code = code[:m[0]] + code[m[2]:m[3]] + " " +
				strings.Join(binds, ",") + code[close+1:]
			folded = true
			break
		}
		if !folded {
			break
		}
	}
	// A one-element string array literal reaches here
	// lexer-folded to .name: const [k] = ['x'] is
	// const [k] = .x, with 'x' still in the literal table.
	dotRe := regexcache.MustCompile(
		`\b(const|let|var)\s*\[\s*(` + identE +
			`)\s*\]\s*=\s*\.(` + identE + `)`)
	for _, m := range dotRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[6]:m[7]]
		for i, lit := range literals {
			if lit == name {
				code = code[:m[0]] + code[m[2]:m[3]] + " " +
					code[m[4]:m[5]] + "=\x01" +
					strconv.Itoa(i) + "\x02" + code[m[1]:]
				break
			}
		}
	}
	arrRe := regexcache.MustCompile(
		`\b(const|let|var)\s*\[([^\]]*)\]\s*=\s*\[`)
	for restart := 0; restart < 16; restart++ {
		folded := false
		for _, m := range arrRe.FindAllStringSubmatchIndex(code, -1) {
			open := m[1] - 1
			close := matchingDelimF(code, open, '[', ']')
			if close < 0 {
				continue
			}
			names := splitTopLevelE(code[m[4]:m[5]])
			values := splitTopLevelE(code[open+1 : close])
			if len(names) == 0 || len(names) > len(values) {
				continue
			}
			var binds []string
			ok := true
			for i, name := range names {
				name = strings.TrimSpace(name)
				val := strings.TrimSpace(values[i])
				if !identOnlyReE.MatchString(name) ||
					!chainOrPlaceholderF(val) {
					ok = false
					break
				}
				binds = append(binds, name+"="+val)
			}
			if !ok {
				continue
			}
			code = code[:m[0]] + code[m[2]:m[3]] + " " +
				strings.Join(binds, ",") + code[close+1:]
			folded = true
			break
		}
		if !folded {
			break
		}
	}
	return code
}

func chainOrPlaceholderF(s string) bool {
	s = stripOuterParensF(s)
	return chainOnlyReE.MatchString(s) ||
		regexcache.MustCompile("^\x01[0-9]+\x02$").MatchString(s)
}

// foldObjectAliasF substitutes a proven object-property
// alias: const o = {n: navigator}; o.n.… and
// const {n} = o. A mutated or reassigned object, or a
// use after a mutation, is not substituted.
func foldObjectAliasF(code string) string {
	if !strings.Contains(code, "{") {
		return code
	}
	type binding struct {
		name  string
		props map[string]string
		end   int
	}
	var binds []binding
	re := regexcache.MustCompile(
		`(?:^|[;,{(\n])\s*(?:(?:const|let|var)\s+)?(` +
			identE + `)\s*=\s*\{`)
	for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if assignedCountE(code, name) != 1 ||
			paramShadowedE(code, name) {
			continue
		}
		open := m[1] - 1
		close := matchingDelimF(code, open, '{', '}')
		if close < 0 {
			continue
		}
		props := map[string]string{}
		for _, entry := range splitTopLevelE(code[open+1 : close]) {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			key, val := entry, entry
			if j := strings.Index(entry, ":"); j >= 0 {
				key = strings.TrimSpace(entry[:j])
				val = stripOuterParensF(entry[j+1:])
			}
			if identOnlyReE.MatchString(key) &&
				chainOnlyReE.MatchString(val) {
				props[key] = val
			}
		}
		if len(props) > 0 {
			binds = append(binds, binding{name, props, close + 1})
		}
	}
	mutated := func(name string, from, to int) bool {
		if from >= to {
			return false
		}
		seg := code[from:to]
		q := regexp.QuoteMeta(name)
		for _, p := range []string{
			`\b` + q + `\s*(?:\.\s*` + identE +
				`|\[[^\]]*\])\s*=(?:[^=>]|$)`,
			`\bdelete\s+` + q + `\b`,
			`\bObject\s*\.\s*(?:assign|defineProperty)\s*\(\s*` + q + `\b`,
		} {
			if regexcache.MustCompile(p).MatchString(seg) {
				return true
			}
		}
		return reassignedE(code, name, from, to)
	}
	for _, b := range binds {
		// Destructuring from the object alias.
		dre := regexcache.MustCompile(
			`\b(const|let|var)\s*\{([^{}]*)\}\s*=\s*` +
				regexp.QuoteMeta(b.name) + `\b`)
		for restart := 0; restart < 8; restart++ {
			folded := false
			for _, m := range dre.FindAllStringSubmatchIndex(code, -1) {
				if m[0] < b.end || mutated(b.name, b.end, m[0]) {
					continue
				}
				var parts []string
				ok := true
				for _, entry := range strings.Split(code[m[4]:m[5]], ",") {
					entry = strings.TrimSpace(entry)
					if entry == "" {
						continue
					}
					prop, alias := entry, entry
					if j := strings.Index(entry, ":"); j >= 0 {
						prop = strings.TrimSpace(entry[:j])
						alias = strings.TrimSpace(entry[j+1:])
					}
					val, seen := b.props[prop]
					if !seen || !identOnlyReE.MatchString(alias) {
						ok = false
						break
					}
					parts = append(parts, alias+"="+val)
				}
				if !ok || len(parts) == 0 {
					continue
				}
				code = code[:m[0]] + code[m[2]:m[3]] + " " +
					strings.Join(parts, ",") + code[m[1]:]
				folded = true
				break
			}
			if !folded {
				break
			}
		}
		// Member uses o.prop.
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(b.name) +
			`\s*\.\s*(` + identE + `)`)
		for restart := 0; restart < 32; restart++ {
			folded := false
			for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
				if m[0] < b.end || !boundaryBefore(code, m[0]) {
					continue
				}
				val, seen := b.props[code[m[2]:m[3]]]
				if !seen || mutated(b.name, b.end, m[0]) {
					continue
				}
				next, ni := nextNonSpaceF(code, m[1])
				if next == '=' && ni+1 < len(code) &&
					code[ni+1] != '=' && code[ni+1] != '>' {
					continue // assignment target: a mutation
				}
				code = code[:m[0]] + val + code[m[1]:]
				folded = true
				break
			}
			if !folded {
				break
			}
		}
	}
	return code
}

// foldIIFEF inlines an immediately-invoked arrow/function
// whose parameters are bound to member-chain arguments
// (or which simply returns an expression), wrapping the
// body in parentheses for the paren fold. A parameter
// reassigned or shadowed inside, or a nested function in
// the body, is not inlined.
func foldIIFEF(code string) string {
	if !strings.Contains(code, "=>") &&
		!strings.Contains(code, "function") {
		return code
	}
	for i := 0; i < len(code); i++ {
		if code[i] != '(' {
			continue
		}
		prev, pi := prevNonSpaceF(code, i)
		if isIdentByte(prev) {
			j := pi
			for j >= 0 && isIdentByte(code[j]) {
				j--
			}
			if code[j+1:pi+1] != "new" &&
				code[j+1:pi+1] != "return" {
				continue
			}
		} else if prev == ')' || prev == ']' || prev == '.' {
			continue
		}
		close := matchingDelimF(code, i, '(', ')')
		if close < 0 {
			continue
		}
		next, ni := nextNonSpaceF(code, close+1)
		if next != '(' {
			continue
		}
		argClose := matchingDelimF(code, ni, '(', ')')
		if argClose < 0 {
			continue
		}
		inner := strings.TrimSpace(code[i+1 : close])
		params, body, ok := parseCallableF(inner)
		if !ok {
			continue
		}
		var args []string
		if argText := strings.TrimSpace(code[ni+1 : argClose]); argText != "" {
			args = splitTopLevelE(argText)
		}
		if len(args) != len(params) {
			continue
		}
		sub := map[string]string{}
		valid := true
		for k, param := range params {
			arg := stripOuterParensF(args[k])
			if !chainOnlyReE.MatchString(arg) ||
				assignedCountE(body, param) > 0 ||
				paramShadowedE(body, param) {
				valid = false
				break
			}
			sub[param] = arg
		}
		if !valid || strings.Contains(body, "=>") ||
			regexcache.MustCompile(`\bfunction\b`).MatchString(body) {
			continue
		}
		for param, arg := range sub {
			body = substituteNameF(body, param, arg)
		}
		code = code[:i] + "(" + body + ")" + code[argClose+1:]
		i = -1
	}
	return code
}

// parseCallableF parses an arrow or function expression
// into parameter names and a single expression body (a
// brace body must be a lone return).
func parseCallableF(inner string) ([]string, string, bool) {
	var paramsText, body string
	if m := regexcache.MustCompile(`^function\s*(?:` + identE +
		`)?\s*\(([^()]*)\)\s*\{([\s\S]*)\}$`).
		FindStringSubmatch(inner); m != nil {
		paramsText, body = m[1], m[2]
		return finishCallableF(paramsText, body, true)
	}
	if m := regexcache.MustCompile(`^\(([^()]*)\)\s*=>\s*([\s\S]+)$`).
		FindStringSubmatch(inner); m != nil {
		paramsText, body = m[1], m[2]
	} else if m := regexcache.MustCompile(`^(` + identE +
		`)\s*=>\s*([\s\S]+)$`).FindStringSubmatch(inner); m != nil {
		paramsText, body = m[1], m[2]
	} else {
		return nil, "", false
	}
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "{") &&
		matchingDelimF(body, 0, '{', '}') == len(body)-1 {
		return finishCallableF(paramsText, body[1:len(body)-1], true)
	}
	return finishCallableF(paramsText, body, false)
}

func finishCallableF(paramsText, body string,
	brace bool) ([]string, string, bool) {
	var params []string
	if strings.TrimSpace(paramsText) != "" {
		for _, p := range strings.Split(paramsText, ",") {
			p = strings.TrimSpace(p)
			if !identOnlyReE.MatchString(p) {
				return nil, "", false
			}
			params = append(params, p)
		}
	}
	body = strings.TrimSpace(body)
	if brace {
		m := regexcache.MustCompile(`^return\s+([\s\S]+?);?$`).
			FindStringSubmatch(body)
		if m == nil {
			return nil, "", false
		}
		body = strings.TrimSpace(m[1])
	}
	if body == "" {
		return nil, "", false
	}
	return params, body, true
}

// substituteNameF replaces uses of name (not a member name
// or object key) with arg.
func substituteNameF(body, name, arg string) string {
	re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	var out strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(body, -1) {
		prev, _ := prevNonSpaceF(body, m[0])
		if prev == '.' {
			continue
		}
		next, _ := nextNonSpaceF(body, m[1])
		if next == ':' && (prev == '{' || prev == ',') {
			continue
		}
		out.WriteString(body[last:m[0]])
		out.WriteString(arg)
		last = m[1]
	}
	out.WriteString(body[last:])
	return out.String()
}

// foldGlobalChainF collapses a repeated global qualifier
// (window.window.…, window.globalThis.… -- as a nested
// Reflect.get produces) to the single window spelling.
var globalChainReF = regexp.MustCompile(
	`\b(?:window|globalThis|self)(?:\s*\.\s*(?:window|globalThis|self))+\b`)

func foldGlobalChainF(code string) string {
	if !strings.Contains(code, ".window") &&
		!strings.Contains(code, ".globalThis") &&
		!strings.Contains(code, ".self") {
		return code
	}
	re := globalChainReF
	for restart := 0; restart < 16; restart++ {
		folded := false
		for _, m := range re.FindAllStringIndex(code, -1) {
			if !boundaryBefore(code, m[0]) ||
				headShadowedE(code, "window") {
				continue
			}
			code = code[:m[0]] + "window" + code[m[1]:]
			folded = true
			break
		}
		if !folded {
			break
		}
	}
	return code
}
