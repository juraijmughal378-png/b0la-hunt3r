package locationguard

import (
	"regexp"
	"strings"
)

// 2026-12-29 adversarial pass: optional chaining
// (location?.assign, location.assign?.(...)), bracket
// members spelled by literal concatenation
// (location['ass'+'ign']), a target built by literal
// concatenation ("java"+"script:...") and a parenthesised
// literal target are the same navigation as the plain
// form. normalize20261229 folds the member spellings to
// dot form before the shape regexes run; a ?. before a
// digit is a ternary with a decimal literal, not optional
// chaining, and is left alone.
var (
	optionalCallBracketRe29 = regexp.MustCompile(`\?\.\s*([(\[])`)
	optionalChainRe29       = regexp.MustCompile(`\?\.(?:[^0-9]|$)`)
	bracketConcatRe29       = regexp.MustCompile(
		`\[\s*((?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")` +
			`(?:\s*\+\s*(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"))+)\s*\]`)
	quotedPartRe29 = regexp.MustCompile(
		`'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`)
	identRe29 = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

func normalize20261229(body string) string {
	body = optionalCallBracketRe29.ReplaceAllString(body, "$1")
	body = optionalChainRe29.ReplaceAllStringFunc(body, func(m string) string {
		if len(m) > 2 {
			return "." + m[2:]
		}
		return "."
	})
	return bracketConcatRe29.ReplaceAllStringFunc(body, func(m string) string {
		sub := bracketConcatRe29.FindStringSubmatch(m)
		name := ""
		for _, part := range quotedPartRe29.FindAllString(sub[1], -1) {
			value, _, ok := parseLiteral(part, 0)
			if !ok {
				return m
			}
			name += value
		}
		if !identRe29.MatchString(name) {
			return m
		}
		return "." + name
	})
}

// parseLiteralExpr reads a literal target expression at or
// after i: a string literal, optionally parenthesised,
// optionally concatenated with further literal operands.
// A concatenation with a non-literal operand is dynamic
// and rejected whole, so "java"+next never inventories as
// the same-origin path "java".
func parseLiteralExpr(s string, i int) (string, int, bool) {
	for i < len(s) {
		for i < len(s) && strings.ContainsRune(" \t\n\r", rune(s[i])) {
			i++
		}
		if i < len(s) && s[i] == '(' {
			i++
			continue
		}
		break
	}
	value, end, ok := parseLiteral(s, i)
	if !ok {
		return "", i, false
	}
	for {
		j := end
		for j < len(s) && strings.ContainsRune(" \t\n\r", rune(s[j])) {
			j++
		}
		if j >= len(s) || s[j] != '+' {
			return value, end, true
		}
		rhs, rhsEnd, ok := parseLiteralExpr(s, j+1)
		if !ok {
			return "", i, false
		}
		value += rhs
		end = rhsEnd
	}
}
