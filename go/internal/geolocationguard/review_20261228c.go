package geolocationguard

import (
	"regexp"
	"strconv"
)

// Third-pass normalisation (2026-12-28): spellings a
// browser executes identically to the direct shapes the
// scanner already inventories are folded to those shapes
// before matching — Reflect.get(obj, 'prop') to
// obj.prop, a single-element array destructure
// [a] = [expr] to a = expr (so alias tracking and
// reassignment invalidation apply unchanged), a
// sequence-expression receiver (0, recv) to (recv), and
// a tagged-template invocation method`...` to
// method(...). Anything else is left byte-identical.

var (
	reviewCReflectGetRe = regexp.MustCompile(
		`\bReflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\)`)
	reviewCArrayDestructureRe = regexp.MustCompile(
		`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*([^\[\]]*?)\s*\]`)
	reviewCSequenceRe      = regexp.MustCompile(`\(\s*(?:0|void\s+0)\s*,\s*`)
	reviewCParenReceiverRe = regexp.MustCompile(
		`\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\)\s*\.`)
	reviewCTaggedRe = regexp.MustCompile(
		`\b(getCurrentPosition|watchPosition|clearWatch)(\x01[0-9]+\x02)`)
	reviewCPlaceholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
	reviewCIdentRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	reviewCReflectShadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b|\bimport\s+(?:\{[^}]*\bReflect\b|Reflect\b)|\([^)]*\bReflect\b[^)]*\)\s*=>|\bReflect\s*=>`)
)

func reviewCNormalize(code string, literals []string) string {
	if !reviewCReflectShadowRe.MatchString(code) {
		code = reviewCReflectGetRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := reviewCReflectGetRe.FindStringSubmatch(m)
			name := ""
			for _, p := range reviewCPlaceholderRe.FindAllStringSubmatch(sub[2], -1) {
				n, err := strconv.Atoi(p[1])
				if err != nil || n < 0 || n >= len(literals) {
					return m
				}
				name += literals[n]
			}
			if !reviewCIdentRe.MatchString(name) {
				return m
			}
			return sub[1] + "." + name
		})
	}
	code = reviewCRewrite(code, reviewCArrayDestructureRe,
		func(sub []string) string { return sub[1] + "=" + sub[2] })
	code = reviewCRewrite(code, reviewCSequenceRe,
		func(sub []string) string { return "(" })
	code = reviewCParenReceiverRe.ReplaceAllString(code, "$1.")
	code = reviewCTaggedRe.ReplaceAllString(code, "$1($2")
	return code
}

// reviewCRewrite applies re only where the match is not
// glued to a preceding member/index/call expression, so
// foo[g] = [x] and f(0, x) keep their meaning.
func reviewCRewrite(code string, re *regexp.Regexp,
	repl func(sub []string) string) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	out := make([]byte, 0, len(code))
	last := 0
	for _, m := range matches {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == ')' || prev == ']' ||
				prev == '_' || prev == '$' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' {
				continue
			}
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, repl(sub)...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}
