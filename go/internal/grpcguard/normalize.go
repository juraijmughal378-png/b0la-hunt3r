package grpcguard

// Shared normalisation helpers (wave 51, sibling pattern):
// identity/method padding must not split aggregation or
// inject detail lines, browser URL spellings must not drop
// an exchange, and host spellings of one authority must
// group together.

import (
	"crypto/sha256"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// normalizeLabel folds identity padding: controls and
// list separators become field breaks, zero-width
// characters drop, extra-letter spellings fold, first
// field wins. A secret/credential/email-shaped label is
// a value, not a name, and redacts with a hash suffix
// so distinct labels stay distinct (2026-12-26).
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

// parseAton parses an inet_aton IPv4 spelling (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) to its 32-bit value.
func parseAton(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		base := 10
		digits := part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return 0, false
		}
		vals[i] = v
	}
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
	}
	last := vals[len(vals)-1]
	limit := uint64(1) << (8 * (4 - len(vals) + 1))
	if last >= limit {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(last)
	return addr, true
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names loopback in any spelling browsers accept:
// localhost, *.localhost, 127/8 in dotted or inet_aton form,
// ::1 and IPv4-mapped loopback.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if addr, ok := parseAton(host); ok {
		return addr>>24 == 127
	}
	return false
}

// cleanSegment strips matrix parameters and control
// characters from one decoded path segment, so a session id
// or a decoded newline never reaches a template.
func cleanSegment(seg string) string {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	// No letter folding here: protobuf service/method
	// names are exact identifiers, a fullwidth/math
	// spelling is a different method (pinned).
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, seg)
}
