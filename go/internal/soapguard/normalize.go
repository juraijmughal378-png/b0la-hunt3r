package soapguard

// Shared normalisation helpers (wave 51, sibling pattern):
// identity/method padding must not split aggregation or
// inject detail lines, browser URL spellings must not drop
// an exchange, and host spellings of one authority must
// group together.

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// normalizeLabel folds identity padding: controls become
// field breaks, zero-width characters drop, first field
// wins.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == ',' || r == ';' || r == '|' {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return foldExtraLetter(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	id := fields[0]
	if reviewSecretShaped(id) || reviewCredentialPair(id) ||
		strings.Contains(id, "@") || models.IsTokenPathSegment(id) ||
		len([]rune(id)) > 64 {
		sum := sha256.Sum256([]byte(id))
		return fmt.Sprintf("{redacted}~%x", sum[:4])
	}
	return id
}

// normalizeMethod drops whitespace/control/zero-width
// characters anywhere in the method and upper-cases it, so
// "P OST" aggregates with "POST" while "GET2" stays itself.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return foldExtraLetter(r)
	}, method)
	method = strings.ToUpper(method)
	if reviewSecretShaped(method) || len(method) > 32 {
		return "{redacted}"
	}
	return method
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it before Go parses it: tab/newline
// characters are stripped, backslashes are separators for
// http(s), and a percent-encoded host is decoded (Go's
// parser rejects escapes there outright, which would drop
// the exchange entirely).
func browserURLSpelling(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http:\\\\") || strings.HasPrefix(lower, "https:\\\\") {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
	return decodePercentHost(raw)
}

func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j]) // bytes, not runes: UTF-8 hosts survive
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded.String() + rest[end:]
}

// cleanSegment strips matrix parameters, control
// characters and invisible format characters (zero-width,
// bidi overrides/isolates, word joiners, BOM, soft
// hyphen) from one decoded path segment, so a session
// id, a decoded newline or a bidi spoof never reaches a
// template, and a zero-width spelling aggregates with
// the plain one.
func cleanSegment(seg string) string {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f:
			return -1
		case r == 0x00ad, r == 0x061c, r == 0x180e,
			r >= 0x200b && r <= 0x200f,
			r == 0x2028, r == 0x2029,
			r >= 0x202a && r <= 0x202e,
			r >= 0x2060 && r <= 0x2064,
			r >= 0x2066 && r <= 0x2069,
			r == 0xfeff:
			return -1
		}
		return foldExtraLetter(r)
	}, seg)
}
