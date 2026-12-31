package cachestorageguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strconv"
	"strings"
	"sync"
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
			!review30BoundaryBefore(code, m[0]) {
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
		return !review30Shadowed(code, name)
	}
	root := review30RootRe.FindString(qualifier)
	return root != "" && !review30Shadowed(code, root)
}

// review30TruthyRoot reports whether expr is a platform
// root/member (always truthy and non-nullish) or a copy
// of one declared earlier in the snippet.
func review30TruthyRoot(code, expr string) bool {
	root := review30RootRe.FindString(strings.TrimSpace(expr))
	if root == "" || review30Shadowed(code, root) && review30PlatformRoots[root] {
		return false
	}
	if review30PlatformRoots[root] {
		return true
	}
	for _, m := range review30BindRe.FindAllStringSubmatch(code, -1) {
		if m[1] == root {
			rhsRoot := review30RootRe.FindString(strings.Trim(m[2], "() \t"))
			return review30PlatformRoots[rhsRoot] &&
				!review30Shadowed(code, rhsRoot)
		}
	}
	return false
}

func review30LiteralEmpty(literals []string, placeholder string) bool {
	loc := review30PlaceholderRe.FindStringSubmatch(placeholder)
	if loc == nil {
		return false
	}
	n, err := strconv.Atoi(loc[1])
	if err != nil {
		return false
	}
	v, ok := review30LiteralAt(literals, n)
	return ok && v == ""
}

func review30Normalize(code string, literals []string) string {
	// Indirect string-eval first: the folded direct call
	// is then expanded by the string-eval pass.
	code = review30RewriteGated(code, review30ReflectBracketRe,
		func(sub []string, m []int) (string, bool) {
			if review30Shadowed(code, "Reflect") {
				return "", false
			}
			name, ok := review30LiteralText(literals, sub[1])
			if !ok || !review30IdentRe.MatchString(name) {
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
			name := review30RootRe.FindString(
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
				if loc := review30PlaceholderRe.FindStringSubmatchIndex(key); loc != nil &&
					loc[0] == 0 && loc[1] == len(key) {
					v, ok := review30LiteralText(literals, key)
					if !ok {
						return "", false
					}
					key = v
				}
				if !review30IdentRe.MatchString(key) ||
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
				if review30PlatformRoots[sub[1]] {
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
			if sub[1] != sub[2] || review30PlatformRoots[sub[1]] {
				return "", false
			}
			return "const " + sub[1] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "let", "var")
	code = review30RewriteGated(code, review30WindowPropRe,
		func(sub []string, m []int) (string, bool) {
			if review30PlatformRoots[sub[2]] ||
				review30Shadowed(code, sub[1]) ||
				review30Shadowed(code, sub[2]) {
				return "", false
			}
			return "const " + sub[2] + "=" + strings.TrimSpace(sub[3]) + ";", true
		}, "window", "globalThis", "self")
	code = review30RewriteGated(code, review30ImplicitRe,
		func(sub []string, m []int) (string, bool) {
			if review30PlatformRoots[sub[2]] ||
				review30Shadowed(code, sub[2]) {
				return "", false
			}
			return sub[1] + "const " + sub[2] + "=" +
				strings.TrimSpace(sub[3]) + ";", true
		}, "=")
	return code
}

// Local equivalents of the second-pass helpers this
// guard does not carry.
var (
	review30PlaceholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	review30IdentRe       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	review30RootRe        = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
	review30BindRe        = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\(?\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*\)*)`)
	review30ShadowMu    sync.Mutex
	review30ShadowCache = map[string]*regexp.Regexp{}
)

var review30PlatformRoots = map[string]bool{
	"navigator": true, "window": true, "globalThis": true,
	"self": true, "top": true, "parent": true, "frames": true,
	"opener": true, "caches": true, "document": true,
	"Reflect": true, "eval": true, "Function": true,
	"setTimeout": true, "setInterval": true,
	"PasswordCredential": true, "FederatedCredential": true,
	"AudioContext": true, "BroadcastChannel": true,
}

func review30Shadowed(code, name string) bool {
	review30ShadowMu.Lock()
	re, ok := review30ShadowCache[name]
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
		review30ShadowCache[name] = re
	}
	review30ShadowMu.Unlock()
	return re.MatchString(code)
}

func review30BoundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !(c == '_' || c == '$' || c == '.' ||
		c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= 0x80)
}

func review30LiteralAt(literals []string, n int) (string, bool) {
	if n < 0 || n >= len(literals) {
		return "", false
	}
	return literals[n], true
}

func review30LiteralText(literals []string, expr string) (string, bool) {
	out := ""
	for _, p := range review30PlaceholderRe.FindAllStringSubmatch(expr, -1) {
		n, err := strconv.Atoi(p[1])
		if err != nil {
			return "", false
		}
		v, ok := review30LiteralAt(literals, n)
		if !ok {
			return "", false
		}
		out += v
	}
	return out, true
}

func review30Reassigned(code, name string, declAt, declEnd int) bool {
	q := regexp.QuoteMeta(name)
	assignRe := regexcache.MustCompile(`\b` + q + `\s*(?:=|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|\+\+|--)`)
	assigns := 0
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] >= declAt && m[1] <= declEnd {
			continue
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
			`|\b(?:function|class|import|catch)\s*\(?\s*` + q + `\b`)
	for _, m := range other.FindAllStringIndex(code, -1) {
		if declAt >= 0 && m[0] < declEnd && m[1] > declAt {
			continue
		}
		return true
	}
	return false
}

// review30StringVars substitutes a string variable
// (declared once, never reassigned, possibly a copy of
// an earlier string variable) at a string-eval argument
// or a Reflect.get key, as the literal it holds.
var (
	review30StringDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:[;,)\n\r]|$)`)
	review30EvalVarArgRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval))\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review30ReflectVarKeyRe = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?Reflect\s*\.\s*get\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\]))*\s*,\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*([,)])`)
	review30EvalCallRe = regexp.MustCompile(
		`(?:\(\s*(?:0|void\s+0)\s*,\s*(eval)\s*\)|((?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(eval|Function|setTimeout|setInterval))\s*\(`)
	review30ParenCalleeRe = regexp.MustCompile(
		`(?:\(\s*){1,2}((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])?\s*\.\s*)?(?:eval|Function|setTimeout|setInterval|Reflect\s*\.\s*get))\s*(?:\)\s*){1,2}\(`)
)

func review30StringVars(code string, literals []string) string {
	if !strings.Contains(code, "eval") && !strings.Contains(code, "Function") &&
		!strings.Contains(code, "setTimeout") && !strings.Contains(code, "setInterval") &&
		!strings.Contains(code, "Reflect") {
		return code
	}
	type decl struct {
		name, rhs string
		at, end   int
	}
	var decls []decl
	counts := map[string]int{}
	for _, m := range review30StringDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if !review30BoundaryBefore(code, m[0]) {
			continue
		}
		name := code[m[2]:m[3]]
		decls = append(decls, decl{name, code[m[4]:m[5]], m[0], m[1]})
		counts[name]++
	}
	if len(decls) == 0 {
		return code
	}
	type stringVar struct {
		expr string
		end  int
	}
	vars := map[string]stringVar{}
	for _, d := range decls {
		if counts[d.name] != 1 || review30PlatformRoots[d.name] ||
			review30Reassigned(code, d.name, d.at, d.end) {
			continue
		}
		if strings.Contains(d.rhs, "\x01") {
			if _, ok := review30LiteralText(literals, d.rhs); ok {
				vars[d.name] = stringVar{d.rhs, d.end}
			}
			continue
		}
		if prev, ok := vars[d.rhs]; ok && prev.end <= d.at {
			vars[d.name] = stringVar{prev.expr, d.end}
		}
	}
	if len(vars) == 0 {
		return code
	}
	substitute := func(code string, re *regexp.Regexp, paren bool) string {
		matches := re.FindAllStringSubmatchIndex(code, -1)
		if len(matches) == 0 {
			return code
		}
		var out strings.Builder
		last := 0
		for _, m := range matches {
			if m[0] < last || !review30BoundaryBefore(code, m[0]) {
				continue
			}
			v, ok := vars[code[m[4]:m[5]]]
			if !ok || v.end > m[0] {
				continue
			}
			out.WriteString(code[last:m[0]])
			out.WriteString(code[m[2]:m[3]])
			if paren {
				out.WriteString("(")
			}
			out.WriteString(v.expr)
			out.WriteString(code[m[6]:m[7]])
			last = m[1]
		}
		out.WriteString(code[last:])
		return out.String()
	}
	code = substitute(code, review30EvalVarArgRe, true)
	code = substitute(code, review30ReflectVarKeyRe, false)
	return code
}

// review30ExpandStringEval expands a literal string-eval
// body to the code it runs, appended after the call (the
// call itself becomes (0)); this guard previously had no
// string-eval surface at all. A Function body runs only
// when immediately invoked. Shadowed callees and member
// lookalikes (foo.eval) stay inert.
func review30ExpandStringEval(code string, literals []string) (string, []string) {
	if !strings.Contains(code, "eval") && !strings.Contains(code, "Function") &&
		!strings.Contains(code, "setTimeout") && !strings.Contains(code, "setInterval") {
		return code, literals
	}
	// Parenthesised callees ((eval)("...")) unwrap first.
	code = review30Rewrite(code, review30ParenCalleeRe,
		func(sub []string, m []int) (string, bool) {
			if m[0] > 0 && (code[m[0]-1] == ')' || code[m[0]-1] == ']') {
				return "", false
			}
			return sub[1] + "(", true
		})
	matches := review30EvalCallRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code, literals
	}
	type expansion struct {
		start, end int
		inner      string
	}
	var expansions []expansion
	for _, m := range matches {
		if !review30BoundaryBefore(code, m[0]) {
			continue
		}
		name, qualified := "", false
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		} else {
			name = code[m[6]:m[7]]
			if m[4] >= 0 {
				qualified = true
				root := review30RootRe.FindString(code[m[4]:m[5]])
				if review30Shadowed(code, root) {
					continue
				}
			}
		}
		if !qualified && review30Shadowed(code, name) {
			continue
		}
		pos := m[1]
		var args []string
		ok := true
		for {
			pos = review30SkipSpace(code, pos)
			arg, next, good := review30LiteralArg(code, literals, pos)
			if !good {
				ok = false
				break
			}
			args = append(args, arg)
			pos = review30SkipSpace(code, next)
			if pos < len(code) && code[pos] == ',' {
				if name == "Function" {
					pos++
					continue
				}
				end, good := review30MatchingParen(code, m[1]-1)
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
		if name == "Function" {
			inner = args[len(args)-1]
			rest := review30SkipSpace(code, pos)
			invoked := rest < len(code) && code[rest] == '(' ||
				strings.HasPrefix(code[rest:], ".call(") ||
				strings.HasPrefix(code[rest:], ".apply(")
			if !invoked {
				continue
			}
		}
		if len(inner) == 0 || len(inner) > 64*1024 {
			continue
		}
		expansions = append(expansions, expansion{m[0], pos, inner})
	}
	if len(expansions) == 0 {
		return code, literals
	}
	var out strings.Builder
	last := 0
	var appended []string
	for _, e := range expansions {
		if e.start < last {
			continue
		}
		out.WriteString(code[last:e.start])
		out.WriteString("(0)")
		last = e.end
		innerCode, innerLiterals := lexJS(e.inner)
		offset := len(literals)
		innerCode = review30PlaceholderRe.ReplaceAllStringFunc(innerCode,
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

func review30SkipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r') {
		i++
	}
	return i
}

func review30LiteralArg(code string, literals []string, pos int) (string, int, bool) {
	value := ""
	for {
		loc := review30PlaceholderRe.FindStringSubmatchIndex(code[pos:])
		if loc == nil || loc[0] != 0 {
			return "", pos, false
		}
		n, err := strconv.Atoi(code[pos+loc[2] : pos+loc[3]])
		if err != nil {
			return "", pos, false
		}
		v, ok := review30LiteralAt(literals, n)
		if !ok {
			return "", pos, false
		}
		value += v
		pos += loc[1]
		next := review30SkipSpace(code, pos)
		if next < len(code) && code[next] == '+' {
			pos = review30SkipSpace(code, next+1)
			continue
		}
		return value, pos, true
	}
}

func review30MatchingParen(code string, open int) (int, bool) {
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

// review30NormalizeAll runs the wave4 folds, string
// variables and string-eval expansion to a fixed point.
func review30NormalizeAll(code string, literals []string) (string, []string) {
	for range 6 {
		before := code
		code = review30Normalize(code, literals)
		code = review30StringVars(code, literals)
		code, literals = review30ExpandStringEval(code, literals)
		if code == before || len(code) > 512*1024 {
			break
		}
	}
	return code, literals
}
