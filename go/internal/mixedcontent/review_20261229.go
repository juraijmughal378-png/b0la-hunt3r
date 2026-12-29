package mixedcontent

import "strings"

// Review 2026-12-29: CSS identifiers may carry escapes,
// so @\69mport is the @import at-rule and u\72l(...) /
// \75rl(...) are the url() function. cssEscapedIdentAt
// parses one identifier at i (escapes included) and
// returns its decoded value and end offset; ok is false
// when the identifier carries no escape, leaving the
// plain spellings to the existing scan.
func cssEscapedIdentAt(css string, i int) (string, int, bool) {
	start := i
	escaped := false
	for i < len(css) {
		c := css[i]
		if c == '\\' {
			if i+1 >= len(css) || css[i+1] == '\n' ||
				css[i+1] == '\r' || css[i+1] == '\f' {
				break // backslash-newline is not an escape
			}
			escaped = true
			i++
			if isHex(css[i]) {
				hexStart := i
				for i < len(css) && i-hexStart < 6 && isHex(css[i]) {
					i++
				}
				// One whitespace terminator is part of
				// the escape, not a separator: the
				// identifier may continue after it.
				if i < len(css) && (css[i] == ' ' || css[i] == '\t' ||
					css[i] == '\n' || css[i] == '\f' || css[i] == '\r') {
					if css[i] == '\r' && i+1 < len(css) && css[i+1] == '\n' {
						i++
					}
					i++
				}
			} else {
				i++
			}
			continue
		}
		if isCSSIdent(c) {
			i++
			continue
		}
		break
	}
	if !escaped || i == start {
		return "", start, false
	}
	return unescapeCSS(css[start:i]), i, true
}

// cssEscapedImportAt parses an escaped-identifier
// @import at css[i] == '@', returning its target.
func cssEscapedImportAt(css string, i int) (string, int, bool) {
	ident, end, ok := cssEscapedIdentAt(css, i+1)
	if !ok || !strings.EqualFold(ident, "import") {
		return "", i, false
	}
	j := skipCSSSpaceAndComments(css, end)
	if raw, next, ok := cssURLOrString(css, j); ok {
		return raw, next, true
	}
	return "", end, true // the at-rule, but no load target
}

// cssEscapedURLAt parses an escaped-identifier url()
// function at i, returning its target.
func cssEscapedURLAt(css string, i int) (string, int, bool) {
	ident, end, ok := cssEscapedIdentAt(css, i)
	if !ok || !strings.EqualFold(ident, "url") {
		return "", i, false
	}
	j := skipCSSSpaceAndComments(css, end)
	if j < len(css) && css[j] == '(' {
		if raw, next, ok := cssURLBody(css, j); ok {
			return raw, next, true
		}
	}
	return "", end, true // the function name, but no load
}
