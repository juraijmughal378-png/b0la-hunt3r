package webcodecsguard

import "regexp"

// Review 2026-12-29b normalisation: a single-element
// array destructure [a] = [expr] binds a to expr exactly
// like a = expr (the historyguard 2026-12-28c pattern),
// so alias tracking and reassignment invalidation apply
// unchanged. Anything else is left byte-identical.

var review29bArrayDestructureRe = regexp.MustCompile(
	`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*([^\[\]]*?)\s*\]`)

func review29bNormalize(code string) string {
	matches := review29bArrayDestructureRe.FindAllStringSubmatchIndex(code, -1)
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
				continue // glued to a member/index/call
			}
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, code[m[2]:m[3]]...)
		out = append(out, '=')
		out = append(out, code[m[4]:m[5]]...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}
