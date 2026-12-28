package sensitivefile

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
)

// Wave J (2026-12-28): separator lookalikes. Slash, dot,
// hyphen and underscore spellings that render as the ASCII
// separator (fraction slash, one dot leader, non-breaking
// hyphen, double low line, …) route like that separator on
// folding frameworks, and a secret glued with one
// (sk<U+2010>live…) is still the secret. Hosts do NOT fold
// these: a hyphen-variant host is a different origin.
var separatorFold = map[rune]rune{
	'\u2044': '/', '\u2215': '/', '\u29f8': '/', '\u29f6': '/',
	'\u2571': '/', '\u29f5': '\\', '\ufe68': '\\',
	'\u2024': '.', '\ufe52': '.', '\u3002': '.', '\uff61': '.',
	'\u2010': '-', '\u2011': '-', '\u2212': '-', '\ufe58': '-',
	'\u2017': '_', '\ufe4d': '_', '\u02cd': '_',
}

func isSeparatorVariant(r rune) bool {
	_, ok := separatorFold[r]
	return ok
}

func foldSeparatorVariants(s string) string {
	return strings.Map(func(r rune) rune {
		if folded, ok := separatorFold[r]; ok {
			return folded
		}
		return r
	}, s)
}

// normalizeLegacyEncoding decodes overlong UTF-8 for '/',
// '.' and '\\' (%c0%af, %c0%ae, %c0%9c and the three-byte
// forms), which flawed IIS-era decoders collapse to the
// ASCII separator. %uXXXX escapes are handled pre-parse
// (normalizeLegacyURLEscapes); a segment-level %u here came
// from double-encoding and stays literal.
func normalizeLegacyEncoding(s string) string {
	return strings.NewReplacer(
		"\xc0\xaf", "/", "\xc0\xae", ".",
		"\xc0\x9c", "\\", "\xc1\x9c", "\\",
		"\xe0\x80\xaf", "/", "\xe0\x80\xae", ".", "\xe0\x81\x9c", "\\",
	).Replace(s)
}

// redactedHash renders a value-bearing host label or zone as
// {redacted}~hash: the value never prints, but distinct
// values stay distinct origins and must not pool a refusal
// on one with a serve on another.
func redactedHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// splitZone separates an IPv6 zone id (fe80::1%eth0): the
// zone is a value, so it renders hashed, never verbatim.
func splitZone(host string) (string, string) {
	if i := strings.Index(host, "%"); i >= 0 && strings.Contains(host[:i], ":") {
		return host[:i], "%" + redactedHash(host[i+1:])
	}
	return host, ""
}

// normalizeLegacyURLEscapes rewrites %uXXXX escapes before
// url.Parse, which would otherwise re-escape the '%' and
// hide the spelling (%u002e -> %25u002e). A recorded
// double-encoded %25u002e does not match and stays literal.
func normalizeLegacyURLEscapes(raw string) string {
	if !strings.Contains(raw, "%u") && !strings.Contains(raw, "%U") {
		return raw
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if n, err := strconv.ParseUint(raw[i+2:i+6], 16, 32); err == nil &&
				!(n >= 0xd800 && n <= 0xdfff) {
				b.WriteString(url.PathEscape(string(rune(n))))
				i += 5
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}
