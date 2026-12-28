package dirlisting

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-J review (2026-12-28): credential/PII template
// segments, disguised Content-Type spellings and
// parent-link file counting honesty. File names and
// secret/PII values never echo into a template or Detail.

// stripFormatRunes drops format/bidi characters and
// folds homoglyph letters, so a disguised spelling
// judges and aggregates like the plain one.
func stripFormatRunes(s string) string {
	s = foldDisguiseRunes(s)
	return strings.Map(func(r rune) rune {
		if r == 0xad || r == 0x61c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x206f ||
			r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff ||
			r >= 0xe0000 && r <= 0xe007f {
			return -1
		}
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, s)
}

// credentialPairName reports a name=value / name:value
// segment whose name names a credential, including
// camelCase compounds (sessionKey=…). Ordinary words
// merely ending in "key" (monkey=banana) stay clean.
func credentialPairName(seg string) (string, bool) {
	i := strings.IndexAny(seg, "=:")
	if i <= 0 || i == len(seg)-1 {
		return "", false
	}
	name := seg[:i]
	folded := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(name))
	switch folded {
	case "key", "token", "secret", "password", "passwd", "pwd",
		"passphrase", "passcode", "auth", "session", "sessionid",
		"sid", "apikey", "credential", "credentials",
		"privatekey", "bearer", "cookie", "otp", "totp", "pin",
		"csrf", "jsessionid":
		return name, true
	}
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid"} {
		if strings.HasSuffix(folded, suffix) && len(folded) > len(suffix) {
			return name, true
		}
	}
	if strings.HasSuffix(folded, "key") && len(folded) > 3 {
		switch folded {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return "", false
		}
		return name, true
	}
	return "", false
}

// piiSegment reports a phone/card/national-ID-shaped
// segment (digits joined by separators, at least seven
// digits): a person's identifier, not route structure.
func piiSegment(seg string) bool {
	digits, separators := 0, 0
	for i, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '-' || r == '.' || r == '(' || r == ')' ||
			r == ' ' || r == '_':
			separators++
		case r == '+' && i == 0:
			separators++
		default:
			return false
		}
	}
	return digits >= 7 && separators > 0
}

// displayTemplateSegment renders one template segment
// safe to print and stable to aggregate: disguised
// spellings folded, credential pairs and PII/secret
// segments redacted, ID segments folded.
func displayTemplateSegment(seg string) string {
	seg = stripFormatRunes(seg)
	if seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if name, ok := credentialPairName(seg); ok {
		return name + "={redacted}"
	}
	switch {
	case secretShapedLabel(seg) || piiSegment(seg):
		return "{redacted}"
	case isIDShaped(seg) || shortIDSegment(seg):
		return "{id}"
	case len([]rune(seg)) > 128:
		// Overlong segments redact rather than print
		// whole (errorleak parity, 2026-12-28 wave-AK).
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// fileLinkKey canonicalises a listed-file href for
// distinct counting: query/fragment variants of one
// file are one file, and sort (query-only), self and
// parent hrefs are navigation, not listed files.
func fileLinkKey(href string) string {
	if i := strings.IndexAny(href, "?#"); i >= 0 {
		href = href[:i]
	}
	for strings.HasPrefix(href, "./") {
		href = href[2:]
	}
	switch href {
	case "", ".", "..", "../", "/":
		return ""
	}
	return href
}
