package importmapguard

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Lane BP wave9 (2026-12-30): host folding. A browser
// resolves fullwidth, ideographic-dot and
// punycode/unicode spellings of one host to the same
// origin (IDNA mapping), inet_aton IPv4 spellings
// (0x7f000001, 0177.0.0.1) to the same address, and
// percent-decodes the host before resolving it.
// Homoglyph hosts stay distinct: they punycode to a
// different name, so they are not folded together.

// canonicalHost folds IDNA/IPv4 host spellings to one
// comparison form.
func canonicalHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip, ok := canonicalIPv4(host); ok {
		return ip
	}
	// IPv6 spellings of one address ([::1] vs the
	// expanded form) are one host (2026-12-31 lane E).
	// A zone suffix stays distinct: browsers do not
	// accept zone ids in URL hosts.
	if strings.Contains(host, ":") && !strings.Contains(host, "%") {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	return host
}

// canonicalIPv4 folds inet_aton spellings (hex, octal,
// fewer than four parts) to dotted decimal. A host that
// is not a valid IPv4 spelling reports false.
func canonicalIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		base, digits := 10, part
		if strings.HasPrefix(digits, "0x") {
			base, digits = 16, digits[2:]
		} else if len(digits) > 1 && digits[0] == '0' {
			base = 8
		}
		if digits == "" {
			return "", false
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return "", false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return "", false
		}
		values[i] = n
	}
	addr := values[len(values)-1]
	for i := 0; i < len(values)-1; i++ {
		addr |= values[i] << (8 * (3 - i))
	}
	return strconv.Itoa(int(addr>>24&0xff)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492), bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// parseURLFolded parses raw, percent-decoding the host
// first when Go's parser rejects it: browsers
// percent-decode the host before resolving it, so
// https://%61pp.example.test/ is app.example.test. The
// decoded host must be plain host characters, so a
// decoded slash or @ cannot smuggle a new authority.
func parseURLFolded(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return parsed, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return parsed, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return parsed, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}
