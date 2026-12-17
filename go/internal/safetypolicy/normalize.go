package safetypolicy

import (
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// normalizeLabel folds an identity label to its first
// field, dropping format characters and blanking
// controls, so padded spellings aggregate and a label
// cannot inject Detail lines.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops
// whitespace/controls anywhere in it; digits and hyphens
// survive so GET2 never merges into GET.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - ('a' - 'A'))
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cleanSegment strips control/format characters from a
// decoded path segment so %0A-style spellings cannot
// inject template or Detail lines.
func cleanSegment(seg string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, seg)
}

// isLoopbackHost reports whether host is a loopback name
// or address (secure context in browsers): localhost and
// subdomains, 127/8 in any WHATWG spelling, ::1 and
// IPv4-mapped loopback.
func isLoopbackHost(host string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip, ok := parseWHATWGIPv4(host); ok {
		return strings.HasPrefix(ip, "127.")
	}
	if u, err := url.Parse("//[" + host + "]"); err == nil {
		if ip := u.Hostname(); ip == "::1" || ip == "::ffff:127.0.0.1" {
			return true
		}
	}
	return host == "::1"
}

// decodePercentHost percent-decodes the authority host
// of an absolute or protocol-relative reference the way
// browsers do; Go's parser rejects escapes there and
// would drop the reference entirely.
func decodePercentHost(raw string) string {
	i := strings.Index(raw, "//")
	if i < 0 {
		return raw
	}
	rest := raw[i+2:]
	end := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		end = j
	}
	authority := rest[:end]
	hostport := authority
	prefix := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		prefix, hostport = authority[:at+1], authority[at+1:]
	}
	host, port := hostport, ""
	if !strings.HasPrefix(hostport, "[") {
		if c := strings.LastIndex(hostport, ":"); c >= 0 {
			host, port = hostport[:c], hostport[c:]
		}
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == host {
		return raw
	}
	// Only plain host characters may result; anything
	// else keeps the original (unparseable) spelling.
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return raw
		}
	}
	return raw[:i+2] + prefix + decoded + port + rest[end:]
}

func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true // "0x" / "0" spell zero in WHATWG parsing
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
