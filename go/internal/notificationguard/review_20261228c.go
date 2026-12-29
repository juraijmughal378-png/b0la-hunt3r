package notificationguard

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
var stringEvalCallReC = regexp.MustCompile(
	`(?:^|[^A-Za-z0-9_$.])(?:` +
		`(?:(?:window|globalThis|self)\s*\.\s*)?(?:eval|Function|setTimeout|setInterval)\s*\(\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)` +
		`|\(\s*(?:0|void\s+0)\s*,\s*(?:(?:window|globalThis|self)\s*\.\s*)?eval\s*\)\s*\(\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)` +
		`|(?:(?:window|globalThis|self)\s*\.\s*)?eval\s*\.\s*call\s*\(\s*[^,()]*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)` +
		`|(?:(?:window|globalThis|self)\s*\.\s*)?eval\s*\.\s*apply\s*\(\s*[^,()]*,\s*\[\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\]` +
		`|Reflect\s*\.\s*construct\s*\(\s*(?:(?:window|globalThis|self)\s*\.\s*)?Function\s*,\s*\[\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\])`)

var stringEvalPlaceholderReC = regexp.MustCompile("\x01([0-9]+)\x02")

func lexJSStringEvalC(snippet string) (string, []string) {
	return lexJSStringEvalDepthC(snippet, 0)
}

func lexJSStringEvalDepthC(snippet string, depth int) (string, []string) {
	code, literals := lexJS(snippet)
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
