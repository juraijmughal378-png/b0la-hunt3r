package loginthrottle

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// Review 2026-12-30 lane AQ: grouping was already per
// scheme://host, but a secret-shaped host label rode
// verbatim into Endpoint/Detail, and a fullwidth host
// spelling split one origin below the failure
// threshold. Hosts now fold like ratelimit's origin
// rule and secret-shaped hosts redact to
// {redacted}~hash, so distinct secret hosts neither
// leak nor pool through the redaction.

// hostFold recovers a unicode host from Go's URL
// parser, which stores raw UTF-8 host bytes as
// latin-1 runes, then folds fullwidth spellings to
// the ASCII host they resolve to (UTS46 mapping).
// Homoglyph hosts are genuinely different DNS names
// and deliberately do not fold.
func hostFold(s string) string {
	latin1 := true
	for _, r := range s {
		if r > 0xff {
			latin1 = false
			break
		}
	}
	if latin1 {
		raw := make([]byte, 0, len(s))
		for _, r := range s {
			raw = append(raw, byte(r))
		}
		if utf8.Valid(raw) {
			s = string(raw)
		}
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		return r
	}, s)
}

// secretHostName reports whether a host must not
// print: a secret-shaped or oversized label anywhere
// in it, or characters no host carries (a hand-built
// endpoint can smuggle anything into the authority).
// An already redacted host passes.
func secretHostName(name string) bool {
	if strings.HasPrefix(name, "{redacted}") {
		return false
	}
	if name == "" || len(name) > 253 {
		return true
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 || containsSecretShape(label) {
			return true
		}
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			r == '-' || r == '.' || r == '_' || r == ':' ||
			r > 0x7f) {
			return true
		}
	}
	return false
}

func hostHash(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:4])
}
