package ratelimit

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Review 2026-12-30 lane AQ (residual from lane AJ):
// grouping was method+path-template only, so served
// hits, throttle evidence and header-capture pooled
// across hosts — 10+10 hits on two hosts fabricated
// the loud verdict, and a 429 on one host suppressed
// another host's loud verdict. Groups are now per
// origin (scheme://host, normalised) plus template,
// mirroring loginthrottle's endpoint rule. Template
// stays path-only; Entry.Origin carries attribution,
// "" for a relative recording. A secret-shaped host
// redacts to {redacted}~hash so distinct secret hosts
// neither leak nor pool through the redaction.

// originOf renders the normalised origin of a parsed
// URL: scheme and host lowercased, trailing dot and
// the scheme's own default port dropped, userinfo
// never included, IPv6/aton spellings canonicalised.
// "" when the recording carried no host.
func originOf(parsed *url.URL) string {
	if parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(foldLookalikes(parsed.Scheme))
	host := normaliseOriginHost(scheme, parsed.Host)
	if scheme == "" {
		return "//" + host
	}
	return scheme + "://" + host
}

// scrubOrigin renders a (possibly hand-built) origin
// safe to print: path/query/fragment and userinfo
// dropped, host normalised and secret-shaped hosts
// redacted, exactly as originOf produces.
func scrubOrigin(origin string) string {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return ""
	}
	scheme := ""
	rest := origin
	if i := strings.Index(origin, "://"); i >= 0 {
		scheme, rest = origin[:i], origin[i+3:]
	} else if strings.HasPrefix(origin, "//") {
		rest = origin[2:]
	} else {
		// A bare authority or junk: judge it as a host
		// so a secret-shaped value still redacts.
		rest = origin
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if rest == "" {
		return ""
	}
	scheme = strings.ToLower(foldLookalikes(scheme))
	if scheme != "" && scheme != "http" && scheme != "https" {
		return "{redacted}"
	}
	host := normaliseOriginHost(scheme, rest)
	if scheme == "" {
		if strings.HasPrefix(origin, "//") {
			return "//" + host
		}
		return host
	}
	return scheme + "://" + host
}

func normaliseOriginHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(hostFold(host)))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = strings.TrimSuffix(name, ".")
	name = atonHost(name)
	if ip := net.ParseIP(name); ip != nil {
		name = ip.String()
	}
	if secretHost(name) {
		name = "{redacted}~" + labelHash(name)
	} else if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	defaultPort := map[string]string{
		"http": "80", "https": "443",
	}[scheme]
	if port == "" || port == defaultPort {
		return name
	}
	return name + ":" + port
}

// secretHost reports whether a host must not print: a
// secret-shaped or oversized label anywhere in it, or
// characters no host carries (a hand-built origin can
// smuggle anything into the authority). An already
// redacted host passes.
func secretHost(name string) bool {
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
		case isFormatRune(r):
			return -1
		}
		return r
	}, s)
}

// decodePercentHost decodes percent-encoded host
// characters a browser resolves (%61pi is api); Go's
// parser rejects escapes in the host outright, which
// would drop the exchange entirely (loginthrottle
// sibling rule).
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
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
}

// atonHost canonicalises inet_aton host spellings
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) to the
// dotted quad, so one origin does not split across
// spellings (loginthrottle sibling rule). Non-aton
// names return unchanged.
func atonHost(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) > 4 {
		return name
	}
	vals := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return name
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x"):
			v, err = strconv.ParseUint(part[2:], 16, 32)
		case len(part) > 1 && part[0] == '0':
			v, err = strconv.ParseUint(part, 8, 32)
		default:
			for _, c := range part {
				if c < '0' || c > '9' {
					return name
				}
			}
			v, err = strconv.ParseUint(part, 10, 32)
		}
		if err != nil {
			return name
		}
		vals = append(vals, v)
	}
	n := len(vals)
	for i := 0; i < n-1; i++ {
		if vals[i] > 255 {
			return name
		}
	}
	if vals[n-1] >= uint64(1)<<(8*(5-n)) {
		return name
	}
	addr := vals[n-1]
	for i := 0; i < n-1; i++ {
		addr |= vals[i] << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)).String()
}
