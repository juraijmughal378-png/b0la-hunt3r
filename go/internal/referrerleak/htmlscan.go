package referrerleak

import (
	"html"
	"net"
	"strconv"
	"strings"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// This file is the hardening-wave HTML surface shared in
// shape with the other HTML guards: only real elements
// are scanned. Comments, template content and the raw /
// RCDATA content of script/style/textarea/title (and
// friends) are inert, attribute names match exactly with
// quoted values consumed whole and entity-decoded, the
// first duplicate attribute wins, and a ">" inside a
// quoted value does not truncate the tag.

// htmlTag is one parsed start tag. Content carries the
// raw text of script/style/textarea/title elements.
type htmlTag struct {
	name    string
	attrs   map[string]string
	content string
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				return // unterminated comment: rest is inert
			}
			i += 4 + end + 3
			continue
		}
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			// <!doctype, <?pi, stray "<": bogus comment to ">".
			if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
				i += gt + 1
			} else {
				return
			}
			continue
		}
		name := lower[start:k]
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		content := ""
		if rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				content = body[i:]
				i = len(body)
			} else {
				content = body[i:close]
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
		}
		if templateDepth > 0 {
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if name == "template" {
			templateDepth = 1
			continue
		}
		fn(htmlTag{name: name, attrs: attrs, content: content})
	}
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
func rawTextClose(lower, name string, from int) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// parseTagAttrs parses attributes from just after a tag
// name to the closing ">", returning the attribute map
// (lower-cased exact names, first duplicate wins, values
// entity-decoded) and the index just past ">", or -1 if
// the tag never closes.
func parseTagAttrs(s string, i int) (map[string]string, int) {
	attrs := map[string]string{}
	for i < len(s) {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			return nil, -1
		}
		if s[i] == '>' {
			return attrs, i + 1
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' &&
			s[i] != '/' && s[i] != '>' {
			i++
		}
		name := asciiLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return nil, -1
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// cleanURLRef applies WHATWG URL cleanup to a reference
// against an http(s) base: leading/trailing C0 controls
// and spaces strip, tab/LF/CR vanish anywhere, and
// backslashes in the scheme/authority/path part (before
// any ? or #) read as slashes for special schemes. NBSP
// is not stripped.
func cleanURLRef(raw string) string {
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
// parsing does for origin comparison: lower case, one
// trailing dot dropped, and IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) in dotted decimal.
func canonicalHostname(host string) string {
	// Fullwidth/full-stop spellings fold as a browser
	// URL parser folds them (2026-12-26); homoglyph and
	// math-letter hosts stay different origins.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimRight(host, "."))
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	// IPv6 spellings (expanded/compressed) are one host;
	// an IPv4-mapped form keeps its spelling, as browsers
	// treat it as a distinct host from the dotted quad.
	if strings.Contains(host, ":") {
		if ip := net.ParseIP(host); ip != nil {
			if rendered := ip.String(); strings.Contains(rendered, ":") {
				return rendered
			}
		}
		return host
	}
	// A punycode label compares as the unicode label it
	// encodes (xn--bcher-kva.example == bücher.example).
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
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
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
	return string(output), true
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

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input (strings.ToLower can change byte length).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
