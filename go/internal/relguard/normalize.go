package relguard

import (
	"net"
	"net/url"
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
	// t.Host carries any port; loopback judgement is on
	// the hostname alone (2026-12-26).
	if h, _, err := net.SplitHostPort(strings.TrimSpace(host)); err == nil {
		host = h
	}
	host = strings.Trim(foldHostIDNA(strings.ToLower(strings.TrimSpace(host))), "[]")
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip, ok := parseWHATWGIPv4(host); ok {
		return strings.HasPrefix(ip, "127.")
	}
	// Expanded and IPv4-mapped spellings fold too:
	// 0:0:0:0:0:0:0:1 and ::ffff:7f00:1 are loopback.
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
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
