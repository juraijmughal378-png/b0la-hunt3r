package beaconguard

import (
	"regexp"
	"strconv"
	"strings"
)

// Third-pass normalisation (2026-12-29c): further
// spellings a browser executes identically to the shapes
// already inventoried are folded before the second-pass
// rules run — a parenthesised string-eval / Reflect.get
// callee ((eval)("..."), new (Function)("...")()), a
// sequence expression ((0, navigator)), an
// array-destructured alias (const [n] = [navigator],
// including a copy of an earlier alias), and a
// string-variable argument (const s = "..."; eval(s),
// const k = 'get' + 'Battery'; Reflect.get(navigator,
// k), including a copy of an earlier string variable).
// The named-frame and Reflect.get rules themselves also
// fold frames.chat.window (the child window itself) and
// Reflect.get(obj, 'prop', receiver). Shadowed callees,
// reassigned string variables and lookalike member
// callees (foo.eval) are left inert: substitution only
// ever inserts a literal placeholder or a plain
// declaration, which the existing shadow/reassignment
// checks then judge.

var (
	review29cParenCalleeRe = regexp.MustCompile(
		`(?:\(\s*){1,2}((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval|Reflect\s*\.\s*get))\s*(?:\)\s*){1,2}\(`)
	review29cSequenceRe = regexp.MustCompile(
		`\(\s*(?:0|void\s+0)\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*|\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\)`)
	review29cArrayAliasRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\[([^\[\]]*)\]\s*=\s*\[([^\[\]]*)\]`)
	review29cStringDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:[;,)\n\r]|$)`)
	review29cEvalVarArgRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval))\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review29cReflectVarKeyRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?Reflect\s*\.\s*get\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*,\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review29cElementRe = regexp.MustCompile(
		`^(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*|[0-9]+|\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)$`)
)

func review29cNormalize(code string, literals []jsLiteral) string {
	code = review29cParenCallee(code)
	code = review29cSequence(code)
	code = review29cArrayAlias(code)
	code = review29cStringVars(code, literals)
	return code
}

// review29cParenCallee unwraps (eval)("...") and its
// qualified / Function / timer / Reflect.get spellings
// to the bare callee call.
func review29cParenCallee(code string) string {
	matches := review29cParenCalleeRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		if m[0] > 0 && (code[m[0]-1] == ')' || code[m[0]-1] == ']') {
			continue // a call result being called, not a grouping
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(code[m[2]:m[3]])
		out.WriteString("(")
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// review29cSequence folds (0, expr) / (void 0, expr) to
// expr: a sequence expression evaluates to its last
// operand.
func review29cSequence(code string) string {
	matches := review29cSequenceRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		if m[0] > 0 && (code[m[0]-1] == ')' || code[m[0]-1] == ']') {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(strings.TrimSpace(code[m[2]:m[3]]))
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// review29cArrayAlias rewrites const [n] = [navigator]
// (and multi-element spellings) to plain declarations
// the alias-chain rule already judges, reassignment
// included.
func review29cArrayAlias(code string) string {
	matches := review29cArrayAliasRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last || !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		if m[1] < len(code) {
			switch code[m[1]] {
			case ';', ',', ')', '}', '\n', '\r', ' ', '\t':
			default:
				continue
			}
		}
		names := strings.Split(code[m[2]:m[3]], ",")
		elems := strings.Split(code[m[4]:m[5]], ",")
		var decls []string
		seen := map[string]bool{}
		ok := true
		for i, name := range names {
			name = strings.TrimSpace(name)
			if name == "" {
				continue // a hole still occupies its slot
			}
			if i >= len(elems) || !review29bIdentRe.MatchString(name) ||
				review29bPlatformRoots[name] || seen[name] ||
				review29bReassigned(code, name, m[0], m[1]) {
				ok = false
				break
			}
			seen[name] = true
			elem := strings.TrimSpace(elems[i])
			if !review29cElementRe.MatchString(elem) {
				ok = false
				break
			}
			decls = append(decls, "const "+name+"="+elem)
		}
		if !ok || len(decls) == 0 {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(strings.Join(decls, ";"))
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

type review29cStringVar struct {
	expr string // placeholder concatenation
	end  int    // index just past the declaration
}

// review29cStringVars substitutes a string variable
// (declared once, never reassigned, possibly a copy of
// an earlier string variable) at a string-eval argument
// or a Reflect.get key, as the literal it holds.
func review29cStringVars(code string, literals []jsLiteral) string {
	type decl struct {
		name, rhs string
		at, end   int
	}
	var decls []decl
	counts := map[string]int{}
	for _, m := range review29cStringDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if !review29bBoundaryBefore(code, m[0]) {
			continue
		}
		name := code[m[2]:m[3]]
		decls = append(decls, decl{name, code[m[4]:m[5]], m[0], m[1]})
		counts[name]++
	}
	if len(decls) == 0 {
		return code
	}
	vars := map[string]review29cStringVar{}
	for _, d := range decls {
		if counts[d.name] != 1 || review29bPlatformRoots[d.name] ||
			review29bReassigned(code, d.name, d.at, d.end) {
			continue
		}
		if strings.Contains(d.rhs, "\x01") {
			valid := true
			for _, p := range review29bPlaceholderRe.FindAllStringSubmatch(d.rhs, -1) {
				n, err := strconv.Atoi(p[1])
				if err != nil {
					valid = false
					break
				}
				if _, ok := review29bLiteralAt(literals, n); !ok {
					valid = false
					break
				}
			}
			if valid {
				vars[d.name] = review29cStringVar{d.rhs, d.end}
			}
			continue
		}
		if prev, ok := vars[d.rhs]; ok && prev.end <= d.at {
			vars[d.name] = review29cStringVar{prev.expr, d.end}
		}
	}
	if len(vars) == 0 {
		return code
	}
	substitute := func(code string, re *regexp.Regexp) string {
		matches := re.FindAllStringSubmatchIndex(code, -1)
		if len(matches) == 0 {
			return code
		}
		var out strings.Builder
		last := 0
		for _, m := range matches {
			if m[0] < last || !review29bBoundaryBefore(code, m[0]) {
				continue
			}
			v, ok := vars[code[m[4]:m[5]]]
			if !ok || v.end > m[0] {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(code[m[2]:m[3]])
			if re == review29cEvalVarArgRe {
				out.WriteString("(")
			}
			out.WriteString(v.expr)
			out.WriteString(code[m[6]:m[7]])
			last = m[1]
		}
		out.WriteString(code[last:])
		return out.String()
	}
	code = substitute(code, review29cEvalVarArgRe)
	code = substitute(code, review29cReflectVarKeyRe)
	return code
}
