package samlguard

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

// cleanDetail folds control and format characters (bidi
// controls, zero-width, C1) in a recorded string so it
// cannot forge report lines or spoof reading order in a
// Detail sentence (wave10: bidi in identity/template rode
// through verbatim).
func cleanDetail(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, value)
}

// normalizeLabel folds identity padding: controls become
// field breaks, format characters drop, first field wins.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod drops whitespace/control/zero-width
// characters anywhere in the method and upper-cases it, so
// "P OST" aggregates with "POST" while "GET2" stays itself.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || unicode.IsControl(r) || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
	// Absolute (scheme://authority) and protocol-relative
	// (//authority) spellings alike (wave10: a RelayState
	// of //evil%2ecom parsed as no host and was missed).
	prefix := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix = i + 3
	} else if strings.HasPrefix(raw, "//") {
		prefix = 2
	} else {
		return raw
	}
	rest := raw[prefix:]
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
		// Byte-preserving: string(byte) would mojibake a
		// UTF-8 host (wave10).
		decoded.WriteByte(hostport[j])
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:prefix] + authority[:at+1] + decoded.String() + rest[end:]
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
		// The unspecified address (0.0.0.0 / ::) reaches
		// the local host in recorded dev traffic, like
		// loopback (wave38).
		return ip.IsLoopback() || ip.IsUnspecified()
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
	// Browsers IDNA-map ideographic/fullwidth dots and
	// fullwidth ASCII in a host (wave10: sp。example。com
	// read as external to sp.example.com).
	host = strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		if r >= '！' && r <= '～' {
			return r - 0xFEE0
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimSpace(host))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = strings.TrimSuffix(name, ".")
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
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, seg)
}

// normalizeParamName folds a parameter-name spelling:
// surrounding/inner whitespace, control and format
// characters drop, and a trailing "[]" array marker
// (the PHP/Rails form convention) is stripped, so a
// padded, zero-width-joined or array-spelled
// SAMLResponse is still inventoried (wave38).
func normalizeParamName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	return strings.TrimSuffix(name, "[]")
}
