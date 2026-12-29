package cachestorageguard

import (
	"regexp"
	"strconv"
)

// Second pass 2026-12-29: Reflect.get(obj, 'prop') is
// obj.prop — the string-literal property spelling (also
// concatenated, 'local' + 'Storage') folded to the dot
// form before matching, so direct, alias and frame
// shapes all see it. A locally shadowed Reflect binding
// or a member lookalike (foo.Reflect.get) is not folded.

var (
	h29bReflectGetRe = regexp.MustCompile(
		`\bReflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\[\s*[0-9]+\s*\])*|\x01[0-9]+\x02))?\s*\)`)
	h29bPlaceholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
	h29bIdentRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	h29bReflectShadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b|\bimport\s+(?:\{[^}]*\bReflect\b|Reflect\b)|\([^)]*\bReflect\b[^)]*\)\s*=>|\bReflect\s*=>`)
)

func h29bNormalizeReflectGet(code string, literals []string) string {
	if h29bReflectShadowRe.MatchString(code) {
		return code
	}
	code = h29cNormalizeReflectAliases(code)
	matches := h29bReflectGetRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	out := make([]byte, 0, len(code))
	last := 0
	for _, m := range matches {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == '_' || prev == '$' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' || prev >= 0x80 {
				continue
			}
		}
		name := ""
		ok := true
		for _, p := range h29bPlaceholderRe.FindAllStringSubmatch(code[m[4]:m[5]], -1) {
			n, err := strconv.Atoi(p[1])
			if err != nil || n < 0 || n >= len(literals) {
				ok = false
				break
			}
			name += literals[n]
		}
		if !ok || !h29bIdentRe.MatchString(name) {
			continue
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, code[m[2]:m[3]]...)
		out = append(out, '.')
		out = append(out, name...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}
