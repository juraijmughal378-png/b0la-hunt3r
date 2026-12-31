package beaconguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strconv"
	"strings"
)

// Fourth-pass normalisation (2026-12-30 wave4):
// container/identity alias wrappers a browser evaluates
// to the wrapped object itself — [root][0], an object
// literal read back by its (last, duplicate) key, an
// IIFE returning root, a constant ternary, Object(root)
// and new Proxy(root, {}) with an empty handler — plus
// assignment-form aliases (let x; x = root, an implicit
// global x = root, window.x = root), logical/default
// aliases of a platform root (root || null, root ?? null,
// const [x = root] = []) and indirect string-eval
// (Reflect.apply(eval, null, ["..."]), eval.call(null,
// "..."), Function.call(null, "...")(), eval(s + ""),
// eval(`${s}`), Reflect['get']) are folded to the plain
// spellings the earlier passes already judge. Shadowed
// Object/Proxy/Reflect/eval/qualifier names, a non-empty
// Proxy handler, the wrong ternary branch and a wrong
// object key are left byte-identical, so they stay
// inert; reassignment is still judged downstream.

const review30Member = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*`
const review30Simple = `(?:null|undefined|true|false|[0-9]+(?:\.[0-9]+)?|\x01[0-9]+\x02|` + review30Member + `)`
const review30Qualifier = `((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?`

var (
	review30ArrayIndexRe = regexp.MustCompile(
		`\[\s*(` + review30Member + `)\s*\]\s*\[\s*0\s*\]`)
	review30ObjectPropRe = regexp.MustCompile(
		`\{([^{}]*)\}\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	review30IIFERe = regexp.MustCompile(
		`\(\s*\(\s*\)\s*=>\s*(?:\{\s*return\s+)?(` + review30Member + `)\s*;?\s*\}?\s*\)\s*\(\s*\)` +
			`|\(\s*function\s*\(\s*\)\s*\{\s*return\s+(` + review30Member + `)\s*;?\s*\}\s*\)\s*\(\s*\)`)
	review30TernaryRe = regexp.MustCompile(
		`\btrue\s*\?\s*(` + review30Member + `)\s*:\s*` + review30Simple +
			`|\bfalse\s*\?\s*` + review30Simple + `\s*:\s*(` + review30Member + `)`)
	review30ObjectWrapRe = regexp.MustCompile(
		review30Qualifier + `(Object)(?:\s*\.\s*(?:freeze|seal|preventExtensions))?\s*\(\s*(` + review30Member + `)\s*\)`)
	review30ProxyRe = regexp.MustCompile(
		`\bnew\s+` + review30Qualifier + `(Proxy)\s*\(\s*(` + review30Member + `)\s*,\s*\{\s*\}\s*\)`)
	review30LogicalDeclRe = regexp.MustCompile(
		`\b(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*(\|\||\?\?)\s*` + review30Simple + `\s*(;|,|\)|\}|$)`)
	review30AndDeclRe = regexp.MustCompile(
		`\b(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*&&\s*(` + review30Member + `)\s*(;|,|\)|\}|$)`)
	review30ArrayDefaultRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*\]\s*=\s*\[\s*(?:undefined\s*)?\]`)
	review30ObjectDefaultRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*\}\s*=\s*\{\s*\}`)
	review30LetAssignRe = regexp.MustCompile(
		`\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30WindowPropRe = regexp.MustCompile(
		`\b(window|globalThis|self)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30ImplicitRe = regexp.MustCompile(
		`(^|[;{}])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + review30Member + `)\s*;`)
	review30ReflectBracketRe = regexp.MustCompile(
		`\bReflect\s*\[\s*(\x01[0-9]+\x02)\s*\]`)
	review30ReflectApplyEvalRe = regexp.MustCompile(
		review30Qualifier + `Reflect\s*\.\s*apply\s*\(\s*` + review30Qualifier +
			`(eval|Function|setTimeout|setInterval)\s*,\s*` + review30Simple +
			`\s*,\s*\[\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*` + review30Simple + `)*\s*\]\s*\)`)
	review30EvalCallApplyRe = regexp.MustCompile(
		review30Qualifier + `(eval|Function|setTimeout|setInterval)\s*\.\s*(call|apply)\s*\(\s*` +
			review30Simple + `\s*,\s*(\[)?\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*` +
			review30Simple + `)*\s*(\])?\s*\)`)
	// This lexer's template form: eval(`${s}`) lexes to
	// eval(<empty dynamic placeholder>;s;).
	review30EvalTemplateSemiRe = regexp.MustCompile(
		`(` + review30Qualifier + `(?:eval|Function|setTimeout|setInterval))\s*\(\s*` +
			`(\x01[0-9]+\x02)\s*;\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*;\s*([,)])`)
	review30EvalVarEmptyRe = regexp.MustCompile(
		`(` + review30Qualifier + `(?:eval|Function|setTimeout|setInterval))\s*\(\s*` +
			`(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*\+\s*(\x01[0-9]+\x02)|(\x01[0-9]+\x02)\s*\+\s*([A-Za-z_$][A-Za-z0-9_$]*)|` +
			`(\x01[0-9]+\x02)\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(\x01[0-9]+\x02))\s*([,)])`)
)

// review30Rewrite applies re at identifier boundaries
// only; repl returns the replacement or ok=false to
// leave the match byte-identical.
func review30Rewrite(code string, re *regexp.Regexp,
	repl func(sub []string, m []int) (string, bool)) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last {
			continue
		}
		// A match starting at a statement separator
		// (implicit-global assignment) needs no boundary.
		if !(code[m[0]] == ';' || code[m[0]] == '{' || code[m[0]] == '}') &&
			!review29bBoundaryBefore(code, m[0]) {
			continue
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		text, ok := repl(sub, m)
		if !ok {
			continue
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(text)
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

// review30RewriteGated skips a rewrite whose marker
// substrings are absent, so huge bodies without the
// spelling never pay the regex scan.
func review30RewriteGated(code string, re *regexp.Regexp,
	repl func(sub []string, m []int) (string, bool), markers ...string) string {
	for _, marker := range markers {
		if strings.Contains(code, marker) {
			return review30Rewrite(code, re, repl)
		}
	}
	return code
}

// review30QualifierOK reports whether a possibly
// qualified platform name is the platform one: a bare
// name must be unshadowed, a qualified one needs an
// unshadowed global-object qualifier.
func review30QualifierOK(code, qualifier, name string) bool {
	if qualifier == "" {
		return !review29bShadowed(code, name)
	}
	root := review29bRootRe.FindString(qualifier)
	return root != "" && !review29bShadowed(code, root)
}

// review30TruthyRoot reports whether expr is a platform
// root/member (always truthy and non-nullish) or a copy
// of one declared earlier in the snippet.
func review30TruthyRoot(code, expr string) bool {
	root := review29bRootRe.FindString(strings.TrimSpace(expr))
	if root == "" || review29bShadowed(code, root) && review29bPlatformRoots[root] {
		return false
	}
	if review29bPlatformRoots[root] {
		return true
	}
	for _, m := range review29bBindRe.FindAllStringSubmatch(code, -1) {
		if m[1] == root {
			rhsRoot := review29bRootRe.FindString(strings.Trim(m[2], "() \t"))
			return review29bPlatformRoots[rhsRoot] &&
				!review29bShadowed(code, rhsRoot)
		}
	}
	return false
}

func review30LiteralEmpty(literals []jsLiteral, placeholder string) bool {
	loc := review29bPlaceholderRe.FindStringSubmatch(placeholder)
	if loc == nil {
		return false
	}
	n, err := strconv.Atoi(loc[1])
	if err != nil {
		return false
	}
	// Template parts are dynamic literals; an empty
	// part value is still exactly empty.
	return n >= 0 && n < len(literals) && literals[n].value == ""
}

func review30Normalize(code string, literals []jsLiteral) string {
	// Indirect string-eval first: the folded direct call
	// is then expanded by the string-eval pass.
	code = review30RewriteGated(code, review30ReflectBracketRe,
		func(sub []string, m []int) (string, bool) {
			if review29bShadowed(code, "Reflect") {
				return "", false
			}
			name, ok := review29bLiteralText(literals, sub[1])
			if !ok || !review29bIdentRe.MatchString(name) {
				return "", false
			}
			return "Reflect." + name, true
		}, "Reflect")
	code = review30RewriteGated(code, review30ReflectApplyEvalRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=Reflect qualifier, 2=callee qualifier,
			// 3=callee, 4=literal body.
			if !review30QualifierOK(code, sub[1], "Reflect") ||
				!review30QualifierOK(code, sub[2], sub[3]) {
				return "", false
			}
			return sub[3] + "(" + sub[4] + ")", true
		}, "Reflect")
	code = review30RewriteGated(code, review30EvalCallApplyRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=qualifier, 2=callee, 3=call/apply,
			// 4='[' (apply), 5=literal body, 6=']'.
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			if sub[3] == "apply" && (sub[4] == "" || sub[6] == "") {
				return "", false
			}
			if sub[3] == "call" && sub[4] != "" {
				return "", false
			}
			return sub[2] + "(" + sub[5] + ")", true
		}, "call", "apply")
	code = review30RewriteGated(code, review30EvalVarEmptyRe,
		func(sub []string, m []int) (string, bool) {
			// sub: 1=callee (with 2=its qualifier), then
			// s+"", ""+s or the lexed `${s}` triple, last
			// group is the closing , or ).
			callee := sub[1]
			name := review29bRootRe.FindString(
				strings.TrimPrefix(callee, sub[2]))
			if !review30QualifierOK(code, sub[2], name) {
				return "", false
			}
			varVar := ""
			switch {
			case sub[3] != "" && review30LiteralEmpty(literals, sub[4]):
				varVar = sub[3]
			case sub[6] != "" && review30LiteralEmpty(literals, sub[5]):
				varVar = sub[6]
			case sub[8] != "" && review30LiteralEmpty(literals, sub[7]) &&
				review30LiteralEmpty(literals, sub[9]):
				varVar = sub[8]
			default:
				return "", false
			}
			return callee + "(" + varVar + sub[10], true
		}, "eval", "Function", "setTimeout", "setInterval")
	code = review30RewriteGated(code, review30EvalTemplateSemiRe,
		func(sub []string, m []int) (string, bool) {
			callee := sub[1]
			name := review29bRootRe.FindString(
				strings.TrimPrefix(callee, sub[2]))
			if !review30QualifierOK(code, sub[2], name) ||
				!review30LiteralEmpty(literals, sub[3]) {
				return "", false
			}
			return callee + "(" + sub[4] + sub[5], true
		}, "eval", "Function", "setTimeout", "setInterval")
	// Container/identity wrappers.
	code = review30RewriteGated(code, review30ArrayIndexRe,
		func(sub []string, m []int) (string, bool) {
			return "(" + strings.TrimSpace(sub[1]) + ")", true
		}, "]")
	code = review30RewriteGated(code, review30ObjectPropRe,
		func(sub []string, m []int) (string, bool) {
			// Parse simple key:expr pairs; a duplicate key
			// keeps its last value, exactly as the browser
			// object does. Any unparseable pair (spread,
			// method, nested value) leaves it inert.
			found := ""
			for _, pair := range strings.Split(sub[1], ",") {
				pair = strings.TrimSpace(pair)
				if pair == "" {
					continue
				}
				key, expr, hasColon := strings.Cut(pair, ":")
				key = strings.TrimSpace(key)
				expr = strings.TrimSpace(expr)
				if !hasColon {
					expr = key // shorthand {navigator}
				}
				if loc := review29bPlaceholderRe.FindStringSubmatchIndex(key); loc != nil &&
					loc[0] == 0 && loc[1] == len(key) {
					v, ok := review29bLiteralText(literals, key)
					if !ok {
						return "", false
					}
					key = v
				}
				if !review29bIdentRe.MatchString(key) ||
					!regexcache.MustCompile(`^`+review30Member+`$`).MatchString(expr) &&
						!regexcache.MustCompile(`^`+review30Simple+`$`).MatchString(expr) {
					return "", false
				}
				if key == sub[2] {
					found = expr
				}
			}
			if found == "" {
				return "", false
			}
			return "(" + found + ")", true
		}, "}")
	code = review30RewriteGated(code, review30IIFERe,
		func(sub []string, m []int) (string, bool) {
			expr := sub[1]
			if expr == "" {
				expr = sub[2]
			}
			return "(" + strings.TrimSpace(expr) + ")", true
		}, "=>", "function")
	code = review30RewriteGated(code, review30TernaryRe,
		func(sub []string, m []int) (string, bool) {
			expr := sub[1]
			if expr == "" {
				expr = sub[2]
			}
			return "(" + strings.TrimSpace(expr) + ")", true
		}, "?")
	code = review30RewriteGated(code, review30ObjectWrapRe,
		func(sub []string, m []int) (string, bool) {
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			return "(" + strings.TrimSpace(sub[3]) + ")", true
		}, "Object")
	code = review30RewriteGated(code, review30ProxyRe,
		func(sub []string, m []int) (string, bool) {
			if !review30QualifierOK(code, sub[1], sub[2]) {
				return "", false
			}
			return "(" + strings.TrimSpace(sub[3]) + ")", true
		}, "Proxy")
	// Logical/default aliases of a platform root.
	code = review30RewriteGated(code, review30LogicalDeclRe,
		func(sub []string, m []int) (string, bool) {
			if !review30TruthyRoot(code, sub[3]) {
				return "", false
			}
			return sub[1] + " " + sub[2] + "=" +
				strings.TrimSpace(sub[3]) + sub[5], true
		}, "||", "??")
	code = review30RewriteGated(code, review30AndDeclRe,
		func(sub []string, m []int) (string, bool) {
			if !review30TruthyRoot(code, sub[3]) {
				return "", false
			}
			return sub[1] + " " + sub[2] + "=" +
				strings.TrimSpace(sub[4]) + sub[5], true
		}, "&&")
	for _, re := range []*regexp.Regexp{review30ArrayDefaultRe, review30ObjectDefaultRe} {
		code = review30Rewrite(code, re,
			func(sub []string, m []int) (string, bool) {
				if review29bPlatformRoots[sub[1]] {
					return "", false
				}
				return "const " + sub[1] + "=" + strings.TrimSpace(sub[2]), true
			})
	}
	// Assignment-form aliases become plain declarations
	// the alias-chain rule already judges (reassignment
	// included).
	code = review30RewriteGated(code, review30LetAssignRe,
		func(sub []string, m []int) (string, bool) {
			if sub[1] != sub[2] || review29bPlatformRoots[sub[1]] {
				return "", false
			}
			return "const " + sub[1] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "let", "var")
	code = review30RewriteGated(code, review30WindowPropRe,
		func(sub []string, m []int) (string, bool) {
			if review29bPlatformRoots[sub[2]] ||
				review29bShadowed(code, sub[1]) ||
				review29bShadowed(code, sub[2]) {
				return "", false
			}
			return "const " + sub[2] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "window", "globalThis", "self")
	code = review30RewriteGated(code, review30ImplicitRe,
		func(sub []string, m []int) (string, bool) {
			if review29bPlatformRoots[sub[2]] ||
				review29bShadowed(code, sub[2]) {
				return "", false
			}
			return sub[1] + "const " + sub[2] + "=" +
				strings.TrimSpace(sub[3]) + ";", true
		}, "=")
	return code
}
