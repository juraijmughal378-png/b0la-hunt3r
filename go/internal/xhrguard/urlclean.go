package xhrguard

import (
	"net/url"
	"strconv"
	"strings"
)

// cleanURLRefBasic applies the context-free WHATWG URL
// cleanup: leading/trailing C0 controls and spaces strip,
// tab/LF/CR vanish anywhere, and backslashes in the
// scheme/authority/path part (before any ? or #) read as
// slashes for special schemes. NBSP is not stripped. An
// opaque (non-http(s)) scheme is returned untouched:
// backslashes there are data.
func cleanURLRefBasic(raw string) string {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08"+
		"\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"+
		"\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	if scheme := urlSchemeOf(raw); scheme != "" &&
		scheme != "http" && scheme != "https" {
		return raw // opaque scheme: backslashes are data
	}
	cut := len(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		cut = i
	}
	return strings.ReplaceAll(raw[:cut], `\`, "/") + raw[cut:]
}

// cleanURLRef applies WHATWG URL cleanup to a reference
// parsed with no base: a special scheme always carries a
// host, so https:evil.test/x and https:/evil.test/x
// resolve to https://evil.test/x, and ///evil.test/x is
// protocol-relative with the extra slashes dropped.
func cleanURLRef(raw string) string {
	raw = cleanURLRefBasic(raw)
	if scheme := urlSchemeOf(raw); scheme == "http" || scheme == "https" {
		rest := strings.TrimLeft(raw[len(scheme)+1:], "/")
		if rest != "" && rest[0] != '?' && rest[0] != '#' && rest[0] != '.' {
			raw = scheme + "://" + rest
		}
	} else if strings.HasPrefix(raw, "///") {
		if rest := strings.TrimLeft(raw, "/"); rest != "" &&
			rest[0] != '?' && rest[0] != '#' {
			raw = "//" + rest
		}
	}
	return decodePercentHost(raw)
}

// cleanURLRefAgainst cleans a reference resolved against
// a base with the given scheme. A same-scheme reference
// without a double slash is a relative path on the base
// origin — https:evil.test/x and https:/evil.test/x on
// an https page name no authority at all — while a
// cross-scheme http:host or http:/host does name that
// host. Only a double slash introduces an authority for
// a same-scheme reference.
func cleanURLRefAgainst(raw, baseScheme string) string {
	raw = cleanURLRefBasic(raw)
	scheme := urlSchemeOf(raw)
	if scheme != "http" && scheme != "https" {
		return cleanURLRef(raw)
	}
	rest := raw[len(scheme)+1:]
	if scheme == strings.ToLower(baseScheme) &&
		!strings.HasPrefix(rest, "//") {
		return rest // relative reference on the base origin
	}
	return cleanURLRef(raw)
}

// decodePercentHost percent-decodes the authority host of
// an absolute or protocol-relative reference, as WHATWG
// host parsing does (https://%65vil.test is evil.test).
// Go's url.Parse rejects percent escapes in a host, so
// without this the reference reads as unparseable and the
// call is missed entirely. A host decoding to a forbidden
// character is left encoded, so it still fails to parse.
func decodePercentHost(raw string) string {
	start := -1
	switch {
	case strings.HasPrefix(raw, "//"):
		start = 2
	default:
		if i := strings.Index(raw, "://"); i > 0 {
			start = i + 3
		}
	}
	if start < 0 || start >= len(raw) {
		return raw
	}
	end := len(raw)
	if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
		end = start + i
	}
	auth := raw[start:end]
	userinfo := ""
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		userinfo, auth = auth[:i+1], auth[i+1:]
	}
	if strings.HasPrefix(auth, "[") || !strings.Contains(auth, "%") {
		return raw
	}
	host, port := auth, ""
	if i := strings.LastIndex(auth, ":"); i >= 0 {
		host, port = auth[:i], auth[i:]
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == "" ||
		strings.ContainsAny(decoded, " /?#@[]\\:<>\"^`{|}") {
		return raw
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f {
			return raw
		}
	}
	return raw[:start] + userinfo + decoded + port + raw[end:]
}

// urlSchemeOf returns the lower-cased scheme of raw, or
// "" for a relative reference.
func urlSchemeOf(raw string) string {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ':' && i > 0 {
			return strings.ToLower(raw[:i])
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return ""
		}
	}
	return ""
}

// canonicalHostname folds a hostname the way WHATWG URL
// parsing does for origin comparison: percent-decoded,
// unicode full-stop variants read as dots, lower case,
// one trailing dot dropped, fullwidth ASCII folded to
// ASCII and punycode (xn--) labels decoded, as IDNA
// processing does (so a fullwidth or punycode spelling
// of the page host is the same origin, not a loud
// cross-origin call), IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) in dotted decimal,
// and IPv6 spellings in expanded hextets (so [::1] equals
// [0:0:0:0:0:0:0:1], while the IPv4-mapped [::ffff:127.0.0.1]
// stays a different host from 127.0.0.1).
func canonicalHostname(host string) string {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = perfReplacer1.Replace(host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.Contains(host, ":") {
		if ip, ok := canonicalIPv6(host); ok {
			return ip
		}
		return host
	}
	host = foldIDNAHost(host)
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	return host
}

// foldIDNAHost folds fullwidth ASCII to ASCII and decodes
// each xn-- label; a label that does not decode cleanly
// is kept as spelled.
func foldIDNAHost(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		label = strings.Map(func(r rune) rune {
			if r >= 0xFF01 && r <= 0xFF5E {
				return r - 0xFEE0
			}
			return r
		}, label)
		if strings.HasPrefix(label, "xn--") {
			if decoded, ok := decodePunycodeLabel(label[4:]); ok {
				label = strings.ToLower(decoded)
			}
		}
		labels[i] = label
	}
	return strings.Join(labels, ".")
}

// decodePunycodeLabel decodes one RFC 3492 punycode
// label (the part after xn--), reporting false on any
// malformed or out-of-range input.
func decodePunycodeLabel(s string) (string, bool) {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	const initialBias, initialN = 72, 128
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	digit := func(c byte) (int, bool) {
		switch {
		case c >= 'a' && c <= 'z':
			return int(c - 'a'), true
		case c >= '0' && c <= '9':
			return int(c-'0') + 26, true
		}
		return 0, false
	}
	var out []rune
	rest := s
	if i := strings.LastIndex(s, "-"); i >= 0 {
		for _, r := range s[:i] {
			if r >= 0x80 {
				return "", false
			}
			out = append(out, r)
		}
		rest = s[i+1:]
	}
	n, idx, bias := initialN, 0, initialBias
	for pos := 0; pos < len(rest); {
		oldIdx, w := idx, 1
		for k := base; ; k += base {
			if pos >= len(rest) {
				return "", false
			}
			d, ok := digit(rest[pos])
			pos++
			if !ok || d > (1<<31-idx)/w {
				return "", false
			}
			idx += d * w
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if d < t {
				break
			}
			if w > (1<<31)/(base-t) {
				return "", false
			}
			w *= base - t
		}
		outLen := len(out) + 1
		bias = adapt(idx-oldIdx, outLen, oldIdx == 0)
		if idx/outLen > 0x10FFFF-n {
			return "", false
		}
		n += idx / outLen
		idx %= outLen
		if n < 0x80 || n > 0x10FFFF || n >= 0xD800 && n <= 0xDFFF {
			return "", false
		}
		out = append(out, 0)
		copy(out[idx+1:], out[idx:])
		out[idx] = rune(n)
		idx++
	}
	if len(out) == 0 {
		return "", false
	}
	return string(out), true
}

// canonicalIPv6 expands an IPv6 host to eight hextets
// without leading zeros, or reports it is not IPv6.
func canonicalIPv6(host string) (string, bool) {
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // zone id is not part of the origin host
	}
	var head, tail []string
	if i := strings.Index(host, "::"); i >= 0 {
		if strings.Contains(host[i+2:], "::") {
			return "", false
		}
		if host[:i] != "" {
			head = strings.Split(host[:i], ":")
		}
		if host[i+2:] != "" {
			tail = strings.Split(host[i+2:], ":")
		}
	} else {
		head = strings.Split(host, ":")
	}
	// An embedded dotted IPv4 tail is two hextets.
	parts := append(head, tail...)
	if len(parts) > 0 && strings.Contains(parts[len(parts)-1], ".") {
		ip, ok := parseWHATWGIPv4(parts[len(parts)-1])
		if !ok {
			return "", false
		}
		b := strings.Split(ip, ".")
		hi, _ := strconv.Atoi(b[0])
		lo, _ := strconv.Atoi(b[1])
		hi2, _ := strconv.Atoi(b[2])
		lo2, _ := strconv.Atoi(b[3])
		parts = append(parts[:len(parts)-1],
			strconv.FormatInt(int64(hi<<8|lo), 16),
			strconv.FormatInt(int64(hi2<<8|lo2), 16))
	}
	if len(parts) > 8 {
		return "", false
	}
	groups := make([]string, 0, 8)
	for i, part := range parts {
		if tail != nil && i == len(head) {
			for len(groups) < 8-(len(parts)-len(head)) {
				groups = append(groups, "0")
			}
		}
		n, err := strconv.ParseUint(part, 16, 32)
		if err != nil || n > 0xffff {
			return "", false
		}
		groups = append(groups, strconv.FormatUint(n, 16))
	}
	for len(groups) < 8 {
		groups = append(groups, "0")
	}
	if len(groups) != 8 {
		return "", false
	}
	return strings.Join(groups, ":"), true
}

// isLoopbackHost reports whether a canonical hostname is
// a loopback spelling: localhost, 127.0.0.0/8 or ::1.
// Browsers treat these as potentially trustworthy, so an
// http loopback target is not a cleartext downgrade.
func isLoopbackHost(canonical string) bool {
	if canonical == "localhost" ||
		canonical == "0:0:0:0:0:0:0:1" {
		return true
	}
	if ip, ok := parseWHATWGIPv4(canonical); ok {
		return strings.HasPrefix(ip, "127.")
	}
	return false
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")
