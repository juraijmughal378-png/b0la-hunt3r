package passwordpolicy

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// patternAllowsShort reports whether a compilable
// pattern still matches some password shorter than 8
// (2026-12-28): ".{4,}", ".+" and "[0-9]{4,}" are weak
// policies, not strong shapes. JS-only patterns RE2
// cannot compile keep the benefit of the doubt, except
// leading lookaheads (2026-12-29): "(?=.{4,}).*" allows
// a 4-character password and must not pose as strong,
// so each leading lookahead is judged as a constraint
// a short candidate must also satisfy.
//
// Wave AN: the candidate set is not just a/A/1/!/space
// repeats — "[xyz]{4,}", "ab{3,}" and "qwerty.*" allow
// short passwords in alphabets that set never tries.
// Candidates now cover every printable-ASCII repeat, the
// pattern's own literal sequence (rotated/repeated), and
// every short string over up to four distinct literal
// characters from the pattern.
func patternAllowsShort(pattern string) bool {
	pattern = jsPatternForRE2(pattern)
	main, constraints, ok := stripLeadingLookaheads(pattern)
	if !ok {
		return false
	}
	anchored, err := regexcache.Compile(`^(?:` + main + `)$`)
	if err != nil {
		return false
	}
	type constraint struct {
		re       *regexp.Regexp
		positive bool
	}
	var compiled []constraint
	for _, c := range constraints {
		re, err := regexcache.Compile(`^(?:` + c.body + `)`)
		if err != nil {
			return false
		}
		compiled = append(compiled, constraint{re, c.positive})
	}
	try := func(s string) bool {
		if len(s) >= 8 || !anchored.MatchString(s) {
			return false
		}
		for _, c := range compiled {
			if c.re.MatchString(s) != c.positive {
				return false
			}
		}
		return true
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

type lookahead struct {
	body     string
	positive bool
}

// stripLeadingLookaheads removes lookaheads anchored at
// the pattern start (after an optional ^), returning
// them as constraints. A lookahead anywhere else, or an
// unbalanced one, reports ok=false: the pattern keeps
// the benefit of the doubt rather than a guessed judge.
func stripLeadingLookaheads(pattern string) (string, []lookahead, bool) {
	rest := strings.TrimPrefix(pattern, "^")
	var out []lookahead
	for strings.HasPrefix(rest, "(?=") || strings.HasPrefix(rest, "(?!") {
		positive := rest[2] == '='
		depth := 0
		inClass := false
		end := -1
		for i := 0; i < len(rest); i++ {
			switch c := rest[i]; {
			case c == '\\':
				i++
			case inClass:
				if c == ']' {
					inClass = false
				}
			case c == '[':
				inClass = true
			case c == '(':
				depth++
			case c == ')':
				depth--
				if depth == 0 {
					end = i
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return "", nil, false
		}
		out = append(out, lookahead{rest[3:end], positive})
		rest = rest[end+1:]
	}
	if strings.Contains(rest, "(?=") || strings.Contains(rest, "(?!") ||
		strings.Contains(rest, "(?<=") || strings.Contains(rest, "(?<!") {
		return "", nil, false
	}
	return rest, out, true
}

// jsPatternForRE2 rewrites JS-only escape spellings a
// browser pattern accepts (compiled with the v flag)
// into RE2 spellings of the same constraint
// (2026-12-29b): \uXXXX and \u{XXXX} become \x{XXXX},
// and long Unicode category names (\p{Letter}) become
// the single-letter class. An escaped backslash is
// copied untouched, so \\u002e stays a literal.
func jsPatternForRE2(pattern string) string {
	if !strings.Contains(pattern, `\`) {
		return pattern
	}
	var b strings.Builder
	for i := 0; i < len(pattern); {
		if pattern[i] != '\\' || i+1 >= len(pattern) {
			b.WriteByte(pattern[i])
			i++
			continue
		}
		switch pattern[i+1] {
		case '\\':
			b.WriteString(`\\`)
			i += 2
		case 'u':
			rest := pattern[i+2:]
			if strings.HasPrefix(rest, "{") {
				if end := strings.Index(rest, "}"); end > 1 &&
					isHex(rest[1:end]) {
					b.WriteString(`\x{` + rest[1:end] + `}`)
					i += 2 + end + 1
					continue
				}
			} else if len(rest) >= 4 && isHex(rest[:4]) {
				b.WriteString(`\x{` + rest[:4] + `}`)
				i += 6
				continue
			}
			b.WriteString(pattern[i : i+2])
			i += 2
		case 'p', 'P':
			rest := pattern[i+2:]
			handled := false
			if strings.HasPrefix(rest, "{") {
				if end := strings.Index(rest, "}"); end > 1 {
					if short, ok := unicodeCategoryShort[rest[1:end]]; ok {
						b.WriteByte('\\')
						b.WriteByte(pattern[i+1])
						b.WriteString(short)
						i += 2 + end + 1
						handled = true
					}
				}
			}
			if !handled {
				b.WriteString(pattern[i : i+2])
				i += 2
			}
		default:
			b.WriteString(pattern[i : i+2])
			i += 2
		}
	}
	return b.String()
}

var unicodeCategoryShort = map[string]string{
	"Letter": "L", "Mark": "M", "Number": "N",
	"Punctuation": "P", "Symbol": "S", "Separator": "Z",
	"Other": "C",
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
			r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}
