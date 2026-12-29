package speculationguard

import (
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// This file is the hardening-wave HTML surface shared in
// shape with the other HTML guards: only real elements
// are scanned. Comments, template and foreign (svg/math)
// content and the raw / RCDATA content of script, style,
// textarea, title, noscript and friends are inert,
// attribute names match exactly with quoted values
// consumed whole and entity-decoded, the first duplicate
// attribute wins, and a ">" inside a quoted value does
// not truncate the tag.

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
	"noembed": true, "noframes": true, "noscript": true,
}

// scanTags calls fn for every start tag outside comments,
// template and foreign content, in document order. HTML
// integration points inside foreign content (wave 20BD:
// svg foreignObject/desc/title, MathML annotation-xml
// with an HTML encoding, MathML text integration points)
// switch back to HTML content, as do breakout elements
// (p, div, …) that pop out of foreign content entirely —
// a speculation-rules script there is a real HTML script.
func scanTags(body string, fn func(htmlTag)) {
	// ASCII-only lowering: Unicode lower-casing changes
	// byte lengths (İ, K) and would shift every index.
	lower := asciiLower(body)
	templateDepth := 0
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore a base token; script and template are
	// still processed in select.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	type frame struct {
		name        string
		integration bool
	}
	var stack []frame
	inForeign := func() bool {
		return len(stack) > 0 && !stack[len(stack)-1].integration
	}
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if inForeign() && strings.HasPrefix(body[i:], "<![CDATA[") {
			// CDATA in foreign content is character data
			// (review 2026-12-28): markup spelled inside it
			// must not pop the foreign stack or break out
			// to HTML. In HTML content it stays the bogus
			// comment handled below.
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				return // unterminated CDATA: rest is inert
			}
			i += 9 + end + 3
			continue
		}
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			// Abruptly closed comments <!--> and <!--->
			// are complete; --!> also closes a comment.
			if strings.HasPrefix(rest, ">") {
				i += 5
				continue
			}
			if strings.HasPrefix(rest, "->") {
				i += 6
				continue
			}
			end := commentEnd(rest)
			if end < 0 {
				return // unterminated comment: rest is inert
			}
			i += 4 + end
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
		attrs, end, selfClosing := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if templateDepth == 0 && !inForeign() {
				switch name {
				case "select":
					inSelect = false
				case "frameset":
					if framesetDepth > 0 {
						framesetDepth--
						if framesetDepth == 0 {
							framesetDone = true
						}
					}
				}
			}
			for s := len(stack) - 1; s >= 0; s-- {
				if stack[s].name == name {
					stack = stack[:s]
					break
				}
			}
			continue
		}
		if name == "plaintext" && !inForeign() {
			if inSelect || framesetDepth > 0 || framesetDone {
				continue
			}
			return
		}
		if templateDepth == 0 && !inForeign() &&
			rawTextElements[name] &&
			(inSelect || framesetDepth > 0 || framesetDone) &&
			name != "script" &&
			!(inSelect && name == "textarea") &&
			!((framesetDepth > 0 || framesetDone) && name == "noframes") {
			continue
		}
		content := ""
		// Raw/RCDATA consumption is an HTML-content rule;
		// inside foreign content these names are ordinary
		// elements and must not swallow past </svg>.
		if rawTextElements[name] && !inForeign() {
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
			if name == "template" && !inForeign() {
				templateDepth++
			}
			continue
		}
		if inForeign() {
			switch {
			case !selfClosing && isIntegrationPoint(name, attrs):
				stack = append(stack, frame{name, true})
				continue
			case isBreakoutElement(name, attrs):
				// Pop out of foreign content; the element
				// itself is HTML content and falls through.
				for len(stack) > 0 && !stack[len(stack)-1].integration {
					stack = stack[:len(stack)-1]
				}
			default:
				if (name == "svg" || name == "math") && !selfClosing {
					stack = append(stack, frame{name, false})
				}
				continue
			}
		}
		if inSelect {
			switch name {
			case "script":
			case "template":
				templateDepth = 1
				continue
			case "input", "keygen", "textarea", "table":
				inSelect = false // table pops the select (2026-12-29c)
			case "select":
				inSelect = false
				continue
			default:
				continue
			}
			fn(htmlTag{name: name, attrs: attrs, content: content})
			continue
		}
		if framesetDepth > 0 || framesetDone {
			switch name {
			case "script":
				if framesetDone {
					continue // "after frameset" ignores it (2026-12-29c)
				}
			case "frame", "frameset", "noframes":
				if framesetDone {
					continue
				}
				if name == "frameset" {
					framesetDepth++
				}
			default:
				continue
			}
			fn(htmlTag{name: name, attrs: attrs, content: content})
			continue
		}
		switch name {
		case "template":
			templateDepth = 1
			continue
		case "svg", "math":
			if !selfClosing {
				stack = append(stack, frame{name, false})
			}
			continue
		case "select":
			inSelect = true
		case "frameset":
			framesetDepth = 1
		}
		fn(htmlTag{name: name, attrs: attrs, content: content})
	}
}

// isIntegrationPoint reports whether a start tag inside
// foreign content switches its children to HTML content:
// SVG foreignObject/desc/title, MathML text integration
// points, and annotation-xml carrying an HTML encoding.
func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := attrs["encoding"]
		return asciiEqualFold(enc, "text/html") ||
			asciiEqualFold(enc, "application/xhtml+xml")
	}
	return false
}

// isBreakoutElement reports whether a start tag inside
// foreign content pops out to HTML content (the HTML
// Standard's breakout list; font only with a color, face
// or size attribute).
func isBreakoutElement(name string, attrs map[string]string) bool {
	switch name {
	case "b", "big", "blockquote", "body", "br", "center",
		"code", "dd", "div", "dl", "dt", "em", "embed",
		"h1", "h2", "h3", "h4", "h5", "h6", "head", "hr",
		"i", "img", "li", "listing", "menu", "meta", "nobr",
		"ol", "p", "pre", "ruby", "s", "small", "span",
		"strong", "strike", "sub", "sup", "table", "tt",
		"u", "ul", "var":
		return true
	case "font":
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return false
}

// commentEnd returns the index just past the --> or --!>
// that closes a comment body, or -1 if it never closes.
func commentEnd(rest string) int {
	for i := 0; i+2 < len(rest); {
		j := strings.Index(rest[i:], "--")
		if j < 0 {
			return -1
		}
		i += j
		if i+2 < len(rest) && rest[i+2] == '>' {
			return i + 3
		}
		if i+3 < len(rest) && rest[i+2] == '!' && rest[i+3] == '>' {
			return i + 4
		}
		i++
	}
	return -1
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices stay aligned with the input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// asciiEqualFold is ASCII case-insensitive equality: the
// script type match must not fold ſ to s the way Unicode
// case folding does.
func asciiEqualFold(a, b string) bool {
	return len(a) == len(b) && asciiLower(a) == asciiLower(b)
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
func rawTextClose(lower, name string, from int) int {
	if name == "script" {
		return scriptDataClose(lower, from)
	}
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

// scriptDataClose finds a script element's close under
// the script-data escaped states (review 2026-12-28c):
// after <!-- a nested <script> double-escapes, so the
// next </script> only ends the double escape and the
// text after it is still script content; --> ends the
// escape from either escaped state, and <!--> / <!--->
// never enter it. A plain first-</script> scan
// truncated a rules JSON carrying that sequence inside
// a string to malformed.
func scriptDataClose(lower string, from int) int {
	escaped, doubleEscaped := false, false
	ends := func(pos int) bool {
		return pos >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[pos]))
	}
	for i := from; i < len(lower); {
		lt := strings.IndexByte(lower[i:], '<')
		dash := -1
		if escaped {
			dash = strings.Index(lower[i:], "-->")
		}
		if dash >= 0 && (lt < 0 || dash < lt) {
			escaped, doubleEscaped = false, false
			i += dash + len("-->")
			continue
		}
		if lt < 0 {
			return -1
		}
		pos := i + lt
		switch {
		case strings.HasPrefix(lower[pos:], "<!--") && !escaped:
			// <!--> and <!---> close the escape as
			// soon as it opens; anything else enters
			// the escaped state.
			rest := lower[pos+len("<!--"):]
			switch {
			case strings.HasPrefix(rest, ">"):
				i = pos + len("<!-->")
			case strings.HasPrefix(rest, "->"):
				i = pos + len("<!--->")
			default:
				escaped = true
				i = pos + len("<!--")
			}
		case strings.HasPrefix(lower[pos:], "</script") &&
			ends(pos+len("</script")):
			if doubleEscaped {
				doubleEscaped = false
				i = skipTagRest(lower, pos+len("</script"))
				continue
			}
			return pos
		case escaped && !doubleEscaped &&
			strings.HasPrefix(lower[pos:], "<script") &&
			ends(pos+len("<script")):
			doubleEscaped = true
			i = pos + len("<script")
		default:
			i = pos + 1
		}
	}
	return -1
}

// skipTagRest returns the index just past the ">" that
// ends a tag, stepping over quoted attribute values; an
// unterminated tag runs to the end of input.
func skipTagRest(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case '"', '\'':
			q := s[i]
			i++
			for i < len(s) && s[i] != q {
				i++
			}
			if i < len(s) {
				i++
			}
		case '>':
			return i + 1
		default:
			i++
		}
	}
	return len(s)
}

// parseTagAttrs parses attributes from just after a tag
// name to the closing ">", returning the attribute map
// (lower-cased exact names, first duplicate wins, values
// entity-decoded), the index just past ">", and whether
// the tag spelled an immediate self-closing "/>" — or
// end -1 if the tag never closes.
func parseTagAttrs(s string, i int) (map[string]string, int, bool) {
	attrs := map[string]string{}
	for i < len(s) {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return nil, -1, false
		}
		if s[i] == '>' {
			return attrs, i + 1, false
		}
		if s[i] == '/' {
			// Only an immediate "/>" is self-closing; a
			// solidus before an attribute name is a parse
			// error browsers recover from by continuing
			// with the attribute.
			if i+1 < len(s) && s[i+1] == '>' {
				return attrs, i + 2, true
			}
			i++
			continue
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
	return nil, -1, false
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

// normalizeHostSpelling folds the host spellings WHATWG
// URL parsing folds before origin comparison:
// percent-decoding, fullwidth letters/digits, and the
// unicode full stops that read as label separators.
func normalizeHostSpelling(host string) string {
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/@:?#[]") {
		host = decoded
	}
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		case r == '。' || r == '．' || r == '｡':
			return '.'
		}
		return r
	}, host)
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// isLoopbackHost reports whether host is a loopback name
// or address in any spelling browsers treat as loopback:
// localhost and *.localhost, 127/8 in dotted, short, hex,
// octal or integer form, and ::1 (including IPv4-mapped).
func isLoopbackHost(host string) bool {
	host = normalizeHostSpelling(host)
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone, if any
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip, ok := parseWHATWGIPv4(host); ok {
		return strings.HasPrefix(ip, "127.")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// canonicalHostname folds a hostname the way WHATWG URL
// parsing does for origin comparison: spelling folds
// above, IPv4 spellings (127.1, 0x7f000001, 0177.0.0.1,
// 2130706433) in dotted decimal, IPv6 in compressed form,
// and every loopback spelling to one name.
func canonicalHostname(host string) string {
	host = normalizeHostSpelling(host)
	if isLoopbackHost(host) {
		return "localhost"
	}
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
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
