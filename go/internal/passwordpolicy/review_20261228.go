package passwordpolicy

import (
	"regexp"
	"strings"
)

// patternAllowsShort reports whether a compilable
// pattern still matches some password shorter than 8
// (2026-12-28): ".{4,}", ".+" and "[0-9]{4,}" are weak
// policies, not strong shapes. JS-only patterns RE2
// cannot compile keep the existing benefit of the
// doubt (validPattern already judged them).
//
// Wave AN: the candidate set is not just a/A/1/!/space
// repeats — "[xyz]{4,}", "ab{3,}" and "qwerty.*" allow
// short passwords in alphabets that set never tries.
// Candidates now cover every printable-ASCII repeat, the
// pattern's own literal sequence (rotated/repeated), and
// every short string over up to four distinct literal
// characters from the pattern.
func patternAllowsShort(pattern string) bool {
	anchored, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return false
	}
	try := func(s string) bool {
		return len(s) < 8 && anchored.MatchString(s)
	}
	for n := 0; n < 8; n++ {
		for c := byte(0x20); c < 0x7f; c++ {
			if try(strings.Repeat(string(c), n)) {
				return true
			}
		}
		if try("Aa1!xY9#"[:n]) {
			return true
		}
	}
	literals := []rune{}
	seen := map[rune]bool{}
	for _, r := range pattern {
		if strings.ContainsRune(`\.[](){}*+?|^$-,`, r) {
			continue
		}
		if !seen[r] {
			seen[r] = true
			literals = append(literals, r)
		}
	}
	// The literal sequence itself, rotated and repeated:
	// "qwerty.*" matches "qwerty", "ab{3,}" matches "abbb"
	// via the enumeration below.
	if len(literals) > 0 {
		seq := string(literals)
		for rot := 0; rot < len(seq); rot++ {
			rotated := seq[rot:] + seq[:rot]
			for n := 0; n < 8; n++ {
				s := strings.Repeat(rotated, 8)[:n]
				if try(s) {
					return true
				}
			}
		}
	}
	if len(literals) > 0 && len(literals) <= 4 {
		var walk func(prefix string)
		found := false
		walk = func(prefix string) {
			if found {
				return
			}
			if try(prefix) {
				found = true
				return
			}
			if len(prefix) >= 7 {
				return
			}
			for _, r := range literals {
				walk(prefix + string(r))
			}
		}
		walk("")
		if found {
			return true
		}
	}
	return false
}
