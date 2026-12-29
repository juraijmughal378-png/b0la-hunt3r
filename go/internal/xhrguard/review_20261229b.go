package xhrguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-29b: a parenthesised optional-chain
// callee ((x?.open)(...)) is the same open() call as
// x.open(...) — grouping parentheses do not change the
// receiver — including through a receiver alias chain
// and a computed member name (both normalised to dot
// form by lexJS before this runs). Strip the grouping
// parentheses so the one matcher judges every spelling.
// A '(' glued to a value ((getXHR().open)(...)) is a
// call result whose receiver cannot be named, and is
// left to the anonymous-receiver shape.
var parenOpen29bRe = regexp.MustCompile(
	`(\(+)\s*(` + chainPat + `\s*\.\s*open)\s*(\)+)\s*\(`)

func normalizeParenOpen29b(code string) string {
	if !strings.Contains(code, "(") {
		return code
	}
	var out strings.Builder
	pos := 0
	for _, m := range parenOpen29bRe.FindAllStringSubmatchIndex(code, -1) {
		if len(code[m[2]:m[3]]) != len(code[m[6]:m[7]]) {
			continue
		}
		j := m[0]
		for j > 0 && (code[j-1] == ' ' || code[j-1] == '\t' ||
			code[j-1] == '\n' || code[j-1] == '\r') {
			j--
		}
		if j > 0 {
			prev := code[j-1]
			if prev == '.' || prev == ')' || prev == ']' ||
				isIdentByte(prev) {
				continue
			}
		}
		out.WriteString(code[pos:m[0]])
		out.WriteString(code[m[4]:m[5]])
		out.WriteString("(")
		pos = m[1]
	}
	if pos == 0 {
		return code
	}
	out.WriteString(code[pos:])
	return out.String()
}
