package webauthnguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-29c helpers: Reflect.get(navigator,
// "credentials") and Reflect.get(window, "navigator")
// name the same objects as the plain member spellings
// credentialguard already resolves, so they fold to
// those spellings before judging. Only the exact
// member names fold; a fake receiver or a different
// member is left untouched.

var reflectGetCRe = regexp.MustCompile(
	`(^|[^\w$.])Reflect\s*\.\s*get\s*\(\s*` +
		`((?:(?:window|globalThis|self)\s*\.\s*)?navigator|window|globalThis|self)` +
		`\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\)`)

func normalizeReflectGetC(code string, literals []string) string {
	if !strings.Contains(code, "Reflect") {
		return code
	}
	return reflectGetCRe.ReplaceAllStringFunc(code, func(m string) string {
		sub := reflectGetCRe.FindStringSubmatch(m)
		receiver := strings.ReplaceAll(sub[2], " ", "")
		receiver = strings.ReplaceAll(receiver, "\t", "")
		name := literalName(literals, sub[3])
		switch {
		case strings.HasSuffix(receiver, "navigator") &&
			name == "credentials":
			return sub[1] + receiver + ".credentials"
		case !strings.HasSuffix(receiver, "navigator") &&
			name == "navigator":
			return sub[1] + receiver + ".navigator"
		case !strings.HasSuffix(receiver, "navigator") &&
			name == "PublicKeyCredential":
			return sub[1] + receiver + ".PublicKeyCredential"
		}
		return m
	})
}
