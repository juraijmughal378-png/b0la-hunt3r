package paymentguard

import (
	"regexp"
	"strings"
)

// 2026-12-29 adversarial pass: names spelled by literal
// concatenation -- new window['Payment'+'Request'](...),
// a computed supportedMethods key (['supported'+'Methods']
// or ['supportedMethods']), and pr['can'+'MakePayment']()
// -- are the same shapes as the plain spellings. Only a
// concatenation that spells exactly the wanted name
// counts; anything else stays quiet.
const quotedPart29 = `(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|` +
	"`(?:[^`\\\\]|\\\\.)*`)"
const concatParts29 = quotedPart29 +
	`(?:` + gapPattern + `\+` + gapPattern + quotedPart29 + `)+`

var (
	constructConcatRe29 = regexp.MustCompile(
		`\bnew` + gapPattern +
			`(?:window|globalThis|self)` + gapPattern + `\[` + gapPattern +
			`(` + concatParts29 + `)` + gapPattern + `\]` + gapPattern + `\(`)
	computedKeyRe29 = regexp.MustCompile(
		`\[` + gapPattern + `(` + quotedPart29 +
			`(?:` + gapPattern + `\+` + gapPattern + quotedPart29 + `)*)` +
			gapPattern + `\]` + gapPattern + `:`)
	capabilityConcatRe29 = regexp.MustCompile(
		`\[` + gapPattern + `(` + concatParts29 + `)` +
			gapPattern + `\]` + gapPattern + `(?:\?\.)?` + gapPattern + `\(`)
)

// concatNameValue29 decodes a literal-concatenation
// fragment ('Pay'+'mentRequest') to its value, or reports
// false when any operand is not a plain literal.
func concatNameValue29(fragment string) (string, bool) {
	var b strings.Builder
	pos := skipSpaceAndComments(fragment, 0)
	for pos < len(fragment) {
		value, end, ok := parseStringLiteralAt(fragment, pos)
		if !ok {
			return "", false
		}
		b.WriteString(value)
		pos = skipSpaceAndComments(fragment, end)
		if pos >= len(fragment) {
			return b.String(), true
		}
		if fragment[pos] != '+' {
			return "", false
		}
		pos = skipSpaceAndComments(fragment, pos+1)
	}
	return "", false
}
