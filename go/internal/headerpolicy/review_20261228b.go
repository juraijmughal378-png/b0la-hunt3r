package headerpolicy

import "strings"

// Wave AK second pass (2026-12-28).

// foldHeaderValue folds a recorded header value's
// disguised spellings (fullwidth/math/tag letters,
// homoglyphs, format runes) to the ASCII value they
// imitate, as header names and SameSite values already
// fold: a disguised public/true/unsafe-url must not
// evade, and a disguised nosniff/DENY/max-age must not
// fabricate a weak verdict. Values are never echoed,
// so folding cannot leak one.
func foldHeaderValue(value string) string {
	value = foldDisguiseRunes(stripFormat(value))
	return strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, value)
}
