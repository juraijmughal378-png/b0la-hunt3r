package notificationguard

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Hardening wave 8 (2026-12-16) JS surface, shared in shape
// with the other JS guards: comments are blanked, identifier
// unicode escapes are decoded and unicode whitespace is
// folded, so the scan sees the code a JS engine runs.
// String literals are copied verbatim (literal parsers decode
// their escapes); code quoted inside a string is therefore
// still counted, as in earlier waves.

// codeView returns the body with JS/HTML comments and regex
// literals replaced by a space, identifier unicode escapes
// decoded and unicode whitespace folded to a plain space.
func codeView(body string) string {
	var b strings.Builder
	b.Grow(len(body))
	prev := byte(0) // last significant byte emitted
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				i = len(body)
			} else {
				i += 2 + end + 2
			}
			b.WriteByte(' ')
		case c == '<' && strings.HasPrefix(body[i:], "<!--"):
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				i = len(body)
			} else {
				i += 4 + end + 3
			}
			b.WriteByte(' ')
		case c == '\'' || c == '"' || c == '`':
			quote := c
			b.WriteByte(c)
			i++
			for i < len(body) {
				b.WriteByte(body[i])
				if body[i] == '\\' && i+1 < len(body) {
					b.WriteByte(body[i+1])
					i += 2
					continue
				}
				if body[i] == quote {
					i++
					break
				}
				if quote != '`' && body[i] == '\n' {
					i++
					break
				}
				i++
			}
			prev = '"'
		case c == '/' && regexAllowed(prev):
			i = scanRegex(body, i)
			b.WriteByte('0')
			prev = '0'
		case c == '\\' && i+1 < len(body) && body[i+1] == 'u':
			if r, n, ok := decodeUnicodeEscape(body[i:]); ok &&
				(r == '$' || r == '_' || r >= 0x80 ||
					('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
					('0' <= r && r <= '9')) {
				b.WriteRune(r)
				i += n
				prev = 'a'
			} else {
				b.WriteByte(c)
				i++
				prev = c
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(body[i:])
			if isJSWhitespace(r) {
				b.WriteByte(' ')
			} else {
				b.WriteString(body[i : i+size])
				prev = 'a'
			}
			i += size
		default:
			b.WriteByte(c)
			if c != ' ' && c != '\t' && c != '\n' && c != '\r' &&
				c != '\f' && c != '\v' {
				prev = c
			}
			i++
		}
	}
	return b.String()
}

func isJSWhitespace(r rune) bool {
	switch r {
	case '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f',
		'\u205f', '\u3000', '\ufeff':
		return true
	}
	return r >= '\u2000' && r <= '\u200a'
}

// regexAllowed reports whether a / at this point can start a
// regex literal rather than division, by the previous
// significant byte.
func regexAllowed(prev byte) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';',
		'+', '-', '*', '%', '<', '>', '^', '~':
		return true
	}
	return false
}

func scanRegex(s string, i int) int {
	inClass := false
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				return j + 1
			}
		case '\n':
			return j
		}
	}
	return len(s)
}

// decodeUnicodeEscape decodes a \uXXXX or \u{...} escape at
// the start of s, returning the rune and bytes used.
func decodeUnicodeEscape(s string) (rune, int, bool) {
	if len(s) >= 6 && s[2] != '{' {
		v := 0
		for _, c := range s[2:6] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		return rune(v), 6, true
	}
	if len(s) >= 5 && s[2] == '{' {
		end := strings.IndexByte(s, '}')
		if end < 0 || end > 10 {
			return 0, 0, false
		}
		v := 0
		for _, c := range s[3:end] {
			d, ok := hexDigit(byte(c))
			if !ok {
				return 0, 0, false
			}
			v = v*16 + d
		}
		if v > 0x10FFFF {
			return 0, 0, false
		}
		return rune(v), end + 1, true
	}
	return 0, 0, false
}

func hexDigit(c byte) (int, bool) {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0'), true
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// precededByMember reports whether the match at start is a
// member of some other object (foo.X, $X, foo?.X) rather than
// the global name it spells.
func precededByMember(body string, start int) bool {
	for start > 0 && (body[start-1] == ' ' || body[start-1] == '\t') {
		start--
	}
	if start == 0 {
		return false
	}
	c := body[start-1]
	return c == '.' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// canonicalHost folds a host the way a browser's origin
// comparison does: case, a trailing dot, IPv6 spelling and
// WHATWG IPv4 spellings (127.1, 0x7f000001, 0177.0.0.1).
func canonicalHost(host string) string {
	host = strings.ToLower(strings.Trim(host, "[]"))
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if v4, ok := whatwgIPv4(host); ok {
		return v4
	}
	return host
}

// whatwgIPv4 parses the WHATWG IPv4 forms: 1-4 dot parts in
// decimal, octal (leading 0) or hex (0x), the last part
// covering the remaining bytes.
func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		v, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = v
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
	addr := last
	for i := 0; i < len(nums)-1; i++ {
		addr += nums[i] << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	if len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X") {
		base, digits = 16, part[2:]
		if digits == "" {
			return 0, true
		}
	} else if len(part) >= 2 && part[0] == '0' {
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// isLoopbackCanonical reports whether a canonical host is a
// loopback browsers treat as a secure context: localhost and
// its subdomains, the whole 127/8 range, and ::1.
func isLoopbackCanonical(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil && ip.To4()[0] == 127
}
