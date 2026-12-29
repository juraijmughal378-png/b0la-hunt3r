package windowopenguard

import (
	"regexp"
	"strconv"
)

// Review 2026-12-29 normalisation: indirect spellings a
// browser executes identically to the direct window.open
// shapes the scanner already inventories are folded to
// those shapes before matching (the historyguard
// 2026-12-28c pattern) — Reflect.get(obj, 'prop') to
// obj.prop, Reflect.apply(qualifier.open, this, args) to
// qualifier.open.apply(this, args), a single-element
// array destructure [a] = [expr] to a = expr (so alias
// tracking and reassignment invalidation apply unchanged),
// and a sequence-expression callee (0, recv) to (recv).
// Anything else is left byte-identical.

var (
	review29ReflectGetRe = regexp.MustCompile(
		`\bReflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\)`)
	review29ReflectApplyRe = regexp.MustCompile(
		`\bReflect\s*\.\s*apply\s*\(\s*(` + qualifierChain + `)\s*\.\s*open\s*,`)
	review29ArrayDestructureRe = regexp.MustCompile(
		`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*([^\[\]]*?)\s*\]`)
	review29SequenceRe      = regexp.MustCompile(`\(\s*(?:0|void\s+0)\s*,\s*`)
	review29PlaceholderRe   = regexp.MustCompile("\x01([0-9]+)\x02")
	review29IdentRe         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	review29ReflectShadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Reflect\b|\bimport\s+(?:\{[^}]*\bReflect\b|Reflect\b)|\([^)]*\bReflect\b[^)]*\)\s*=>|\bReflect\s*=>`)
)

func review29Normalize(code string, literals []string) string {
	if !review29ReflectShadowRe.MatchString(code) {
		code = review29ReflectGetRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := review29ReflectGetRe.FindStringSubmatch(m)
			name := ""
			for _, p := range review29PlaceholderRe.FindAllStringSubmatch(sub[2], -1) {
				n, err := strconv.Atoi(p[1])
				if err != nil || n < 0 || n >= len(literals) {
					return m
				}
				name += literals[n]
			}
			if !review29IdentRe.MatchString(name) {
				return m
			}
			return sub[1] + "." + name
		})
		code = review29ReflectApplyRe.ReplaceAllString(code, "$1.open.apply(")
	}
	code = review29Rewrite(code, review29ArrayDestructureRe,
		func(sub []string) string { return sub[1] + "=" + sub[2] })
	code = review29Rewrite(code, review29SequenceRe,
		func(sub []string) string { return "(" })
	return code
}

// review29Rewrite applies re only where the match is not
// glued to a preceding member/index/call expression, so
// foo[o] = [x] and f(0, x) keep their meaning.
func review29Rewrite(code string, re *regexp.Regexp,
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
