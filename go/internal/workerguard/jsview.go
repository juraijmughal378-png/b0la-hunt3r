package workerguard

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Hardening wave 8 (2026-12-16) JS surface, shared in shape
// with the other JS guards: comments are blanked, identifier
// unicode escapes are decoded and unicode whitespace is
// folded, so the scan sees the code a JS engine runs.
// Wave 62: string/template literal spans are recorded so
// code quoted inside a literal is inert, while template
// interpolations (${...}) stay live code.

// litSpan is a [start, end) range of the code view that is
// literal text (a string, or a template literal's text
// segments), never executable code.
type litSpan struct{ start, end int }

// codeView returns the body with JS/HTML comments and regex
// literals replaced by a space, identifier unicode escapes
// decoded and unicode whitespace folded to a plain space.
func codeView(body string) string {
	view, _ := codeViewSpans(body)
	return view
}

// codeViewSpans is codeView plus the literal spans. The
// template/interpolation nesting is an explicit stack, so
// deeply nested template literals cannot recurse or blow
// up: the pass is linear in the body.
func codeViewSpans(body string) (string, []litSpan) {
	var b strings.Builder
	b.Grow(len(body))
	var spans []litSpan
	type frame struct {
		template  bool
		brace     int // interpolation brace depth; -1 base code
		spanStart int
	}
	frames := []frame{{brace: -1}}
	prev := byte(0) // last significant byte emitted
	lastWord := ""  // last identifier, for regex disambiguation
	i := 0
	for i < len(body) {
		top := frames[len(frames)-1]
		c := body[i]
		if top.template {
			switch {
			case c == '\\' && i+1 < len(body):
				b.WriteString(body[i : i+2])
				i += 2
			case c == '`':
				b.WriteByte(c)
				i++
				spans = append(spans, litSpan{top.spanStart, b.Len()})
				frames = frames[:len(frames)-1]
				prev, lastWord = '"', ""
			case c == '$' && i+1 < len(body) && body[i+1] == '{':
				spans = append(spans, litSpan{top.spanStart, b.Len()})
				b.WriteString("${")
				i += 2
				frames = append(frames, frame{brace: 1})
				prev, lastWord = '{', ""
			default:
				b.WriteByte(c)
				i++
			}
			continue
		}
		switch {
		case i == 0 && c == '#' && i+1 < len(body) && body[i+1] == '!':
			// Hashbang: comment to end of line.
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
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
			// Annex B HTML-like comment in JS: to end
			// of line only. The classic script-hiding
			// shape <!-- \n code \n //--> runs code.
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		case c == '-' && strings.HasPrefix(body[i:], "-->") &&
			atLineStart(body, i):
			// Annex B HTML-like close comment, only at
			// the start of a line (else it is -- >).
			for i < len(body) && body[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		case c == '\'' || c == '"':
			quote := c
			start := b.Len()
			b.WriteByte(c)
			i++
			for i < len(body) {
				b.WriteByte(body[i])
				if body[i] == '\\' && i+1 < len(body) {
					b.WriteByte(body[i+1])
					i += 2
					continue
				}
				i++
				if body[i-1] == quote || body[i-1] == '\n' {
					break
				}
			}
			spans = append(spans, litSpan{start, b.Len()})
			prev, lastWord = '"', ""
		case c == '`':
			frames = append(frames,
				frame{template: true, spanStart: b.Len()})
			b.WriteByte(c)
			i++
		case c == '/' && regexAllowed(prev, lastWord):
			i = scanRegex(body, i)
			b.WriteByte('0')
			prev, lastWord = '0', ""
		case c == '\\' && i+1 < len(body) && body[i+1] == 'u':
			if r, n, ok := decodeUnicodeEscape(body[i:]); ok &&
				(r == '$' || r == '_' || r >= 0x80 ||
					('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
					('0' <= r && r <= '9')) {
				b.WriteRune(r)
				i += n
				prev = 'a'
				lastWord = appendWord(lastWord, string(r))
			} else {
				b.WriteByte(c)
				i++
				prev, lastWord = c, ""
			}
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(body[i:])
			if isJSWhitespace(r) {
				b.WriteByte(' ')
			} else {
				b.WriteString(body[i : i+size])
				prev = 'a'
				lastWord = appendWord(lastWord, body[i:i+size])
			}
			i += size
		default:
			b.WriteByte(c)
			i++
			if top.brace >= 1 {
				if c == '{' {
					frames[len(frames)-1].brace++
				} else if c == '}' {
					frames[len(frames)-1].brace--
					if frames[len(frames)-1].brace == 0 {
						frames = frames[:len(frames)-1]
						// Resume the template; its
						// next text segment starts
						// at this closing brace.
						frames[len(frames)-1].spanStart = b.Len() - 1
						prev, lastWord = '"', ""
						continue
					}
				}
			}
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
				c == '\f' || c == '\v':
			case isIdentByte(c):
				prev = 'a'
				lastWord = appendWord(lastWord, string(c))
			default:
				prev, lastWord = c, ""
			}
		}
	}
	if top := frames[len(frames)-1]; top.template {
		spans = append(spans, litSpan{top.spanStart, b.Len()})
	}
	return b.String(), spans
}

// atLineStart reports whether pos is at the start of a
// line, allowing leading spaces/tabs.
func atLineStart(s string, pos int) bool {
	for pos > 0 && (s[pos-1] == ' ' || s[pos-1] == '\t') {
		pos--
	}
	return pos == 0 || s[pos-1] == '\n' || s[pos-1] == '\r'
}

// inSpans reports whether pos lies inside a literal span.
// Spans are disjoint literal-text regions in source order,
// so a binary search suffices however many literals the
// snippet carries.
func inSpans(spans []litSpan, pos int) bool {
	i := sort.Search(len(spans), func(i int) bool {
		return spans[i].start > pos
	}) - 1
	return i >= 0 && pos < spans[i].end
}

// appendWord tracks the current identifier for regex
// disambiguation, capped so a huge identifier run cannot
// make lexing quadratic.
func appendWord(word, add string) string {
	if len(word) > 16 {
		return word
	}
	return word + add
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '$' || c == '_'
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
// significant byte and identifier (return /re/ is a regex,
// x / y is division).
func regexAllowed(prev byte, lastWord string) bool {
	switch lastWord {
	case "return", "typeof", "case", "delete", "void", "in",
		"of", "instanceof", "new", "throw", "yield", "await",
		"else", "do":
		return true
	}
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

// precededByMember reports whether the match at start is
// glued to a member/identifier (foo.new, $new, xnew) rather
// than a standalone keyword. Only immediate adjacency
// counts: a preceding word separated by space (return new
// Worker(...)) is a separate token, not a member.
func precededByMember(body string, start int) bool {
	if start == 0 {
		return false
	}
	c := body[start-1]
	return c == '.' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// maxLiteralScan bounds one string literal's scan so many
// unterminated literals cannot make parsing quadratic.
const maxLiteralScan = 65536

// parseJSString reads a JS string literal at or after i
// (skipping whitespace), decoding escapes as a JS engine
// does. A template literal containing ${ is dynamic and
// rejected, as is any non-literal. Returns the value and the
// index just past the closing quote.
func parseJSString(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	start := i
	var b strings.Builder
	for i < len(s) && i-start <= maxLiteralScan {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if quote != '`' && (c == '\n' || c == '\r') {
			return "", i, false
		}
		if c == '\\' && i+1 < len(s) {
			decoded, next := decodeJSEscape(s, i)
			b.WriteString(decoded)
			i = next
			continue
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// parseLiteralConcat reads a literal, joining literal +
// literal concatenations into the value a browser uses. A
// literal glued to a dynamic part is rejected: the dynamic
// part can change the meaning (an @authority, a path), so
// the prefix alone is never guessed.
func parseLiteralConcat(s string, i int) (string, int, bool) {
	first, end, ok := parseJSString(s, i)
	if !ok {
		return "", end, false
	}
	var value strings.Builder
	value.WriteString(first)
	for {
		j := end
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' ||
			s[j] == '\r' || s[j] == '\f' || s[j] == '\v') {
			j++
		}
		if j >= len(s) || s[j] != '+' {
			return value.String(), end, true
		}
		next, nextEnd, ok := parseJSString(s, j+1)
		if !ok {
			return "", end, false
		}
		value.WriteString(next)
		end = nextEnd
	}
}

func decodeJSEscape(s string, i int) (string, int) {
	c := s[i+1]
	switch c {
	case 'n':
		return "\n", i + 2
	case 't':
		return "\t", i + 2
	case 'r':
		return "\r", i + 2
	case 'b':
		return "\b", i + 2
	case 'f':
		return "\f", i + 2
	case 'v':
		return "\v", i + 2
	case '\n':
		return "", i + 2
	case '\r':
		if i+2 < len(s) && s[i+2] == '\n' {
			return "", i + 3
		}
		return "", i + 2
	case 'x':
		if i+3 < len(s) {
			hi, ok1 := hexDigit(s[i+2])
			lo, ok2 := hexDigit(s[i+3])
			if ok1 && ok2 {
				return string(rune(hi*16 + lo)), i + 4
			}
		}
	case 'u':
		if r, n, ok := decodeUnicodeEscape(s[i:]); ok {
			return string(r), i + n
		}
	default:
		if c >= '0' && c <= '7' {
			v := int(c - '0')
			j := i + 2
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7' {
				v = v*8 + int(s[j]-'0')
				j++
			}
			return string(rune(v)), j
		}
	}
	return string(c), i + 2
}

// canonicalHost folds a host the way a browser's origin
// comparison does: case, a trailing dot, IPv6 spelling and
// WHATWG IPv4 spellings (127.1, 0x7f000001, 0177.0.0.1).
func canonicalHost(host string) string {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if strings.Contains(host, "%") {
		if decoded, err := url.PathUnescape(host); err == nil {
			host = strings.ToLower(decoded)
		}
	}
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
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

// canonicalHostPort is canonicalHost plus the port, with a
// scheme-default port (including leading-zero spellings)
// folded away, so app.test and app.test:0443 compare equal
// on https while app.test:8443 does not.
func canonicalHostPort(u *url.URL) string {
	host := canonicalHost(u.Hostname())
	port := u.Port()
	if port == "" {
		return host
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return host + ":" + port
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" || scheme == "wss") && n == 443 ||
		(scheme == "http" || scheme == "ws") && n == 80 {
		return host
	}
	return host + ":" + strconv.Itoa(n)
}

// cleanURLBasic applies the context-free browser URL
// cleanup: leading/trailing C0 controls and spaces strip,
// tab/LF/CR are removed anywhere, and backslashes are
// slashes for the special schemes these guards judge.
func cleanURLBasic(ref string) string {
	ref = strings.Trim(ref, " \x00\x01\x02\x03\x04\x05\x06\x07\x08"+
		"\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19"+
		"\x1a\x1b\x1c\x1d\x1e\x1f")
	ref = wsStripReplacer.Replace(ref)
	return strings.ReplaceAll(ref, "\\", "/")
}

// cleanURLRef cleans a literal reference parsed with no
// base (a new URL base argument): WHATWG special-scheme
// parsing then ignores any number of slashes before the
// authority, and https:host names host as the authority.
func cleanURLRef(ref string) string {
	ref = cleanURLBasic(ref)
	lower := strings.ToLower(ref)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			rest := ref[len(scheme):]
			if strings.HasPrefix(rest, "/") {
				return scheme + "//" + strings.TrimLeft(rest, "/")
			}
			if rest != "" && rest[0] != '?' && rest[0] != '#' {
				return scheme + "//" + rest
			}
			return ref
		}
	}
	if strings.HasPrefix(ref, "//") {
		return "//" + strings.TrimLeft(ref, "/")
	}
	return ref
}

// cleanURLRefAgainst cleans a literal reference resolved
// against a base with the given scheme. A same-scheme
// reference without a double slash is a relative path on
// the base origin — https:cdn.other.test/w.js and
// https:/cdn.other.test/w.js on an https page name no
// authority at all — while a cross-scheme http:host or
// http:/host does name that host.
func cleanURLRefAgainst(ref, baseScheme string) string {
	ref = cleanURLBasic(ref)
	lower := strings.ToLower(ref)
	for _, scheme := range []string{"https:", "http:"} {
		if !strings.HasPrefix(lower, scheme) {
			continue
		}
		if strings.TrimSuffix(scheme, ":") != strings.ToLower(baseScheme) {
			return cleanURLRef(ref)
		}
		rest := ref[len(scheme):]
		if strings.HasPrefix(rest, "//") {
			return scheme + "//" + strings.TrimLeft(rest, "/")
		}
		return rest
	}
	if strings.HasPrefix(ref, "//") {
		return "//" + strings.TrimLeft(ref, "/")
	}
	return ref
}

// decodeAuthorityHost percent-decodes the host of an
// absolute or protocol-relative reference the way a
// browser's URL parser does before DNS/IPv4 parsing
// (http://%31%32%37.0.0.1 is 127.0.0.1), so Go's url.Parse
// — which rejects % in a host — can read it. A decoded
// host carrying structural characters (/, @, :, ...) is a
// forbidden host in a browser, so the raw reference is
// returned and parsing fails instead of the decoded text
// re-splitting the authority.
func decodeAuthorityHost(raw string) string {
	rest, prefix := raw, ""
	if i := strings.Index(rest, "://"); i >= 0 {
		prefix, rest = rest[:i+3], rest[i+3:]
	} else if strings.HasPrefix(rest, "//") {
		prefix, rest = "//", rest[2:]
	} else {
		return raw
	}
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, authority = authority[:i+1], authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		if i := strings.Index(authority, "]"); i >= 0 {
			host, port = authority[:i+1], authority[i+1:]
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i:]
	}
	if !strings.Contains(host, "%") {
		return raw
	}
	decoded, err := url.PathUnescape(host)
	if err != nil {
		return raw
	}
	for _, r := range decoded {
		if r <= ' ' || r == 0x7f ||
			strings.ContainsRune("/?#@:[]\\^|<>\"`{}", r) {
			return raw
		}
	}
	return prefix + userinfo + decoded + port + tail
}
