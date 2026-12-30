package motionguard

import (
	"regexp"
	"strconv"
	"strings"
)

// Wave-AU review (2026-12-28), third pass: a string handed
// to eval / Function / setTimeout / setInterval is code the
// browser runs, but lexJS replaces it with a placeholder, so
// the shape inside was invisible. lexJSStringEvalC lexes the
// snippet, then lexes each such string argument (literal or
// +-concatenation of literals, global or window/globalThis/
// self qualified only — a member foo.eval is not the global)
// and appends it, placeholder indices offset into the merged
// literal table. Depth is capped; inert strings stay inert.
// Lane AB wave4 (2026-12-30): the Function body is the
// LAST argument — earlier arguments are parameter names,
// so Function('x', body), Function.call/apply and
// Reflect.construct/apply(Function, [...]) lex only the
// final literal (a non-literal body lexes nothing, and a
// parameter name is never inventoried as code).
// Reflect.apply(eval, recv, [code]) and a parenthesised
// (window.)eval / (Function) run the string identically
// to the direct forms and are folded in the same pass.
const (
	litC       = `\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*`
	globalC    = `(?:(?:window|globalThis|self)\s*\.\s*)?`
	lastLitC   = `(?:` + litC + `\s*,\s*)*(` + litC + `)\s*,?\s*`
	parenOpenC = `(?:\(\s*)+`
	parenShutC = `(?:\s*\))+`
)

var stringEvalCallReC = regexp.MustCompile(
	`(?:^|[^A-Za-z0-9_$.])(?:` +
		globalC + `(?:eval|setTimeout|setInterval)\s*\(\s*(` + litC + `)` +
		`|` + globalC + `Function\s*\(\s*` + lastLitC + `\)` +
		`|\(\s*(?:0|void\s+0)\s*,\s*` + globalC + `eval\s*\)\s*\(\s*(` + litC + `)` +
		`|` + globalC + `eval\s*\.\s*call\s*\(\s*[^,()]*,\s*(` + litC + `)` +
		`|` + globalC + `eval\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*(` + litC + `)\s*\]` +
		`|` + globalC + `Function\s*\.\s*call\s*\(\s*[^,()]*,\s*` + lastLitC + `\)` +
		`|` + globalC + `Function\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*` + lastLitC + `\]` +
		`|Reflect\s*\.\s*construct\s*\(\s*` + globalC + `Function\s*,\s*\[\s*` + lastLitC + `\]` +
		`|Reflect\s*\.\s*apply\s*\(\s*` + globalC + `(?:eval|setTimeout|setInterval)\s*,\s*[^,()]*,\s*\[\s*(` + litC + `)` +
		`|Reflect\s*\.\s*apply\s*\(\s*` + globalC + `Function\s*,\s*[^,()]*,\s*\[\s*` + lastLitC + `\]` +
		`|` + parenOpenC + globalC + `eval` + parenShutC + `\s*\(\s*(` + litC + `)` +
		`|` + parenOpenC + globalC + `Function` + parenShutC + `\s*\(\s*` + lastLitC + `\))`)

var stringEvalPlaceholderReC = regexp.MustCompile("\x01([0-9]+)\x02")

func lexJSStringEvalC(snippet string) (string, []string) {
	return lexJSStringEvalDepthC(snippet, 0)
}

func lexJSStringEvalDepthC(snippet string, depth int) (string, []string) {
	code, literals := lexJS(snippet)
	return expandStringEvalC(code, literals, depth)
}

// expandStringEvalC appends the lexed body of each
// string-eval call already present in lexed code.
func expandStringEvalC(code string, literals []string, depth int) (string, []string) {
	if depth >= 3 {
		return code, literals
	}
	for _, m := range stringEvalCallReC.FindAllStringSubmatchIndex(code, -1) {
		start, end := -1, -1
		for g := 1; 2*g+1 < len(m); g++ {
			if m[2*g] >= 0 {
				start, end = m[2*g], m[2*g+1]
				break
			}
		}
		if start < 0 {
			continue
		}
		var inner strings.Builder
		ok := true
		for _, p := range stringEvalPlaceholderReC.FindAllStringSubmatch(
			code[start:end], -1) {
			n, err := strconv.Atoi(p[1])
			if err != nil || n < 0 || n >= len(literals) {
				ok = false
				break
			}
			inner.WriteString(literals[n])
		}
		if !ok || inner.Len() == 0 {
			continue
		}
		innerCode, innerLits := lexJSStringEvalDepthC(inner.String(), depth+1)
		offset := len(literals)
		innerCode = stringEvalPlaceholderReC.ReplaceAllStringFunc(innerCode,
			func(s string) string {
				n, _ := strconv.Atoi(
					stringEvalPlaceholderReC.FindStringSubmatch(s)[1])
				return "\x01" + strconv.Itoa(n+offset) + "\x02"
			})
		literals = append(literals, innerLits...)
		code += ";\n" + innerCode
	}
	return code, literals
}
