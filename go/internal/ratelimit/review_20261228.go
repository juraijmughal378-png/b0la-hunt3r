package ratelimit

import (
	"strconv"
	"strings"
)

// decodeJSONUnicodeEscapes decodes \uXXXX escapes so a
// JSON refusal body ("too\u0020many requests") matches
// the plain phrase (2026-12-28). Invalid escapes pass
// through unchanged.
func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+5 < len(s) && s[i+1] == 'u' {
			if n, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
