package downloadguard

import (
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 37 HTML surface: only markup a browser would act on
// is scanned. Comments (including abrupt <!--> and --!>
// closes), doctypes and bogus comments are skipped, quoted
// attribute values may contain '>', and the content of
// raw-text elements (script, style, textarea, title,
// iframe fallback, xmp, noembed, noframes, noscript) and
// template content is inert text, never markup. A
// <plaintext> tag makes the rest of the document text.

type htmlTag struct {
	name    string
	attrs   map[string]string
	content string
}

func scanTags(body string) []htmlTag {
	var tags []htmlTag
	lower := strings.ToLower(body)
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			i = skipComment(body, i)
			continue
		case i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' || body[i+1] == '/'):
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return tags
			}
			i += end + 1
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			i++
			continue
		}
		tag, next := parseTag(body, i)
		i = next
		if tag.name == "plaintext" {
			tags = append(tags, tag)
			return tags
		}
		switch tag.name {
		case "script", "style", "textarea", "title", "iframe",
			"xmp", "noembed", "noframes", "noscript":
			content, after := rawTextContent(body, lower, i, tag.name)
			tag.content = content
			i = after
		case "template":
			i = skipTemplate(body, lower, i)
		}
		tags = append(tags, tag)
	}
	return tags
}

func skipComment(body string, i int) int {
	rest := body[i+4:]
	if strings.HasPrefix(rest, ">") {
		return i + 5
	}
	if strings.HasPrefix(rest, "->") {
		return i + 6
	}
	end, width := -1, 0
	if j := strings.Index(rest, "-->"); j >= 0 {
		end, width = j, 3
	}
	if j := strings.Index(rest, "--!>"); j >= 0 && (end < 0 || j < end) {
		end, width = j, 4
	}
	if end < 0 {
		return len(body)
	}
	return i + 4 + end + width
}

func parseTag(body string, start int) (htmlTag, int) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	tag := htmlTag{name: strings.ToLower(body[nameStart:i]), attrs: map[string]string{}}
	for i < len(body) {
		for i < len(body) && (isHTMLSpace(body[i]) || body[i] == '/') {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			i++
			break
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		name := strings.ToLower(body[attrStart:i])
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				i++
				valueStart := i
				for i < len(body) && body[i] != quote {
					i++
				}
				value = body[valueStart:i]
				if i < len(body) {
					i++
				}
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = body[valueStart:i]
			}
		}
		if name != "" {
			if _, seen := tag.attrs[name]; !seen {
				tag.attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return tag, i
}

func rawTextContent(body, lower string, i int, name string) (string, int) {
	close := "</" + name
	for from := i; ; {
		idx := strings.Index(lower[from:], close)
		if idx < 0 {
			return body[i:], len(body)
		}
		at := from + idx
		after := at + len(close)
		if after >= len(body) || strings.ContainsRune(" \t\n\f\r/>", rune(body[after])) {
			end := strings.IndexByte(body[at:], '>')
			if end < 0 {
				return body[i:at], len(body)
			}
			return body[i:at], at + end + 1
		}
		from = after
	}
}

func skipTemplate(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		open := indexTag(lower, i, "<template")
		close := indexTag(lower, i, "</template")
		if close < 0 {
			return len(body)
		}
		if open >= 0 && open < close {
			depth++
			i = open + len("<template")
			continue
		}
		depth--
		end := strings.IndexByte(body[close:], '>')
		if end < 0 {
			return len(body)
		}
		i = close + end + 1
		if depth == 0 {
			return i
		}
	}
	return i
}

func indexTag(lower string, from int, prefix string) int {
	for {
		idx := strings.Index(lower[from:], prefix)
		if idx < 0 {
			return -1
		}
		at := from + idx
		after := at + len(prefix)
		if after >= len(lower) || strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return at
		}
		from = after
	}
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// normalizeLabel trims an identity label and drops control
// characters, so padded spellings aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	// Controls drop (pinned: " alice\nFAKE" aggregates
	// with "aliceFAKE"); padding trims.
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return foldExtraLetter(r)
	}, label)
	label = strings.TrimSpace(label)
	if label == "" {
		return ""
	}
	if reviewLabelShaped(label) {
		return "{redacted}~" + reviewHashSuffix(label)
	}
	// A token-shaped field riding after a name (a JWT,
	// a long random token) is secret material, not a
	// label (wave 9, 2026-12-30; sibling parity).
	for _, field := range strings.Fields(label) {
		if models.IsTokenPathSegment(field) {
			return "{redacted}~" + reviewHashSuffix(label)
		}
	}
	return label
}

// normalizeMethod upper-cases a method and drops whitespace
// and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return foldExtraLetter(r)
	}, method)
	method = strings.ToUpper(method)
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

// parsePage parses a recorded page or reference URL.
// Browsers percent-decode the host before resolving it;
// Go's parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed.
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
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
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// resolveRef resolves a reference against the page the way
// a browser does, including special-scheme references
// without slashes: a same-scheme https:host/path is a
// relative path on the page origin, while a
// different-scheme http:host/path names that host.
func resolveRef(page *url.URL, raw string) (*url.URL, error) {
	raw = normalizeRef(raw)
	if i := strings.Index(raw, ":"); i > 0 {
		scheme := strings.ToLower(raw[:i])
		if (scheme == "http" || scheme == "https") &&
			!strings.HasPrefix(raw[i+1:], "//") {
			rest := strings.TrimLeft(raw[i+1:], "/\\")
			if strings.EqualFold(scheme, page.Scheme) {
				return page.ResolveReference(&url.URL{Path: rest}), nil
			}
			return parsePage(scheme + "://" + rest)
		}
	}
	ref, err := parsePage(raw)
	if err != nil {
		return nil, err
	}
	return page.ResolveReference(ref), nil
}

// foldHostSpelling folds the host spellings browsers
// IDNA-map before resolving (2026-12-29): the unicode
// label separators U+3002, U+FF0E and U+FF61 read as '.',
// and fullwidth ASCII reads as ASCII, so
// app。example。test and ａｐｐ.example.test are the
// app.example.test origin.
func foldHostSpelling(host string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u3002', '\uff61':
			return '.'
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		return r
	}, host)
}

// canonicalHost folds host spellings browsers treat as one
// host: case, percent-encoding, unicode label separators
// and fullwidth letters, inet_aton IPv4 forms and IPv6
// spellings. localhost is not folded to 127.0.0.1 —
// they are different origins.
func canonicalHost(host string) string {
	host = foldHostSpelling(strings.ToLower(strings.Trim(host, "[]")))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = foldHostSpelling(decoded)
	}
	host = decodePunycodeHosts(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIPv4(host); ok {
		return ip.String()
	}
	return host
}

func atonIPv4(host string) (net.IP, bool) {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return nil, false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return nil, false
		}
		values[i] = n
	}
	var addr uint32
	switch len(parts) {
	case 1:
		addr = uint32(values[0])
	case 2:
		addr = uint32(values[0])<<24 | uint32(values[1])
	case 3:
		addr = uint32(values[0])<<24 | uint32(values[1])<<16 | uint32(values[2])
	case 4:
		addr = uint32(values[0])<<24 | uint32(values[1])<<16 |
			uint32(values[2])<<8 | uint32(values[3])
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)), true
}

// isLoopbackHost reports whether the host is one browsers
// treat as a secure context even over http: localhost and
// *.localhost (trailing dot included), any loopback IP,
// and inet_aton spellings of 127/8.
func isLoopbackHost(host string) bool {
	host = foldHostSpelling(strings.ToLower(strings.Trim(host, "[]")))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = foldHostSpelling(decoded)
	}
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ip, ok := atonIPv4(host)
	return ok && ip.IsLoopback()
}
