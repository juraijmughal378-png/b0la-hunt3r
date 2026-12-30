package deserial

// Shared normalisation helpers (wave 51, sibling pattern):
// identity/method padding must not split aggregation or
// inject detail lines, browser URL spellings must not drop
// an exchange, and host spellings of one authority must
// group together.

import (
	"net"
	"strconv"
	"strings"
	"unicode"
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
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		label = foldExtraLetters(fields[0])
		// The percent-decoded spelling judges the
		// same: %73k-… is a secret with one escape,
		// not a name (wave 6, 2026-12-30).
		if reviewLabelShaped(label) ||
			percentEncodedLabelShaped(label) {
			return "{redacted}~" + reviewHashSuffix(label)
		}
		return label
	}
	return ""
}

// percentEncodedLabelShaped reports whether percent-
// decoding a label (up to four passes, tolerant of a
// stray invalid escape) reveals a label shape or a
// field/list separator the raw spelling hid. A harmless
// escape (alice%2Dbob) decodes to an ordinary name and
// stays.
func percentEncodedLabelShaped(name string) bool {
	decoded := name
	for pass := 0; pass < 4 && strings.Contains(decoded, "%"); pass++ {
		next := tolerantPercentDecode(decoded)
		if next == decoded {
			break
		}
		decoded = next
		if reviewLabelShaped(foldExtraLetters(decoded)) ||
			strings.ContainsAny(decoded, " \t\r\n,;|") {
			return true
		}
	}
	return false
}

// tolerantPercentDecode decodes valid %XX escapes and
// leaves invalid ones as spelled, so one bad escape
// does not blind the check.
func tolerantPercentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexDigit(s[i+1]); ok1 {
				if lo, ok2 := hexDigit(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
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
		return r
	}, method)
	method = strings.ToUpper(foldExtraLetters(method))
	if method == "" {
		return ""
	}
	if reviewSecretShaped(method) || len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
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
	var decodedB strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decodedB.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decodedB.WriteByte(hostport[j])
	}
	decoded := decodedB.String()
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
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

// canonicalHostPort folds host spellings of one authority:
// case, trailing root dot, the scheme's own default port
// (only that scheme's), IPv6 literal spellings and loopback
// spellings (rendered localhost; *.localhost keeps its name).
func canonicalHostPort(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = decodePunycodeHosts(strings.TrimSuffix(name, "."))
	switch {
	case isLoopbackHost(name) && !strings.HasSuffix(name, ".localhost"):
		name = "localhost"
	default:
		if ip := net.ParseIP(name); ip != nil {
			name = ip.String()
		} else if addr, ok := parseAton(name); ok && strings.Contains(name, ".") {
			name = net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
		}
	}
	if net.ParseIP(name) == nil && !strings.Contains(name, ":") {
		// A secret-shaped host label is credential
		// material, not route structure, exactly like a
		// secret path segment (2026-12-29).
		labels := strings.Split(name, ".")
		for i, label := range labels {
			if reviewSecretShaped(label) {
				labels[i] = "{redacted}"
			}
		}
		name = strings.Join(labels, ".")
	}
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	if port != "" {
		if code, err := strconv.Atoi(port); err == nil {
			if strings.EqualFold(scheme, "https") && code == 443 ||
				strings.EqualFold(scheme, "http") && code == 80 {
				port = ""
			} else {
				port = strconv.Itoa(code)
			}
		}
	}
	if port == "" {
		return name
	}
	return name + ":" + port
}

// cleanSegment strips matrix parameters and control
// characters from one decoded path segment, so a session id
// or a decoded newline never reaches a template.
func cleanSegment(seg string) string {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, seg)
}
