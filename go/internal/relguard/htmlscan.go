package relguard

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
	// With scripting enabled noscript content is text,
	// so a fallback <link> inside it loads nothing.
	"noscript": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore link/base tokens; script and template
	// are still processed in select.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	var stack []foreignCtx
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			// Abruptly closed empty comments <!--> and
			// <!---> end at once; --!> also closes.
			if strings.HasPrefix(body[i:], "<!-->") {
				i += 5
				continue
			}
			if strings.HasPrefix(body[i:], "<!--->") {
				i += 6
				continue
			}
			end, term := commentEnd(body[i+4:])
			if end < 0 {
				return // unterminated comment: rest is inert
			}
			i += 4 + end + term
			continue
		}
		if foreignRootOf(stack) != "" &&
			strings.HasPrefix(body[i:], "<![CDATA[") {
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				return
			}
			i += 9 + end + 3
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
			if i+1 < len(body) && (body[i+1] == '!' ||
				body[i+1] == '?' || body[i+1] == '/') {
				// <!doctype, <?pi, </>: bogus comment to ">",
				// so markup quoted inside it stays inert.
				if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
					i += gt + 1
				} else {
					return
				}
			} else {
				i++ // stray "<" is text, not a comment
			}
			continue
		}
		name := lower[start:k]
		if k < len(body) && !isHTMLSpace(body[k]) &&
			body[k] != '/' && body[k] != '>' {
			// The tag name continues past the ASCII
			// run (<link:foo>, <a.foo>): an unknown
			// element, not the element it prefixes.
			// Skip the whole tag, quoted values whole.
			_, end := parseTagAttrs(body, k)
			if end < 0 {
				return
			}
			i = end
			continue
		}
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		selfClosing := end >= 2 && body[end-2] == '/'
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if templateDepth == 0 {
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
			stack = popForeign(stack, name)
			continue
		}
		if name == "plaintext" {
			if inSelect || framesetDepth > 0 || framesetDone ||
				foreignRootOf(stack) != "" {
				continue
			}
			return
		}
		if foreignRootOf(stack) != "" {
			switch {
			case isBreakout(name, attrs):
				stack = nil // HTML again; fall through
			case name == "svg" || name == "math":
				if !selfClosing {
					stack = append(stack, foreignCtx{name: name})
				}
				continue
			case isIntegrationPoint(name, attrs):
				if !selfClosing {
					stack = append(stack,
						foreignCtx{name: name, integration: true})
				}
				continue
			case name == "template":
				templateDepth++
				continue
			default:
				if rawTextElements[name] && !selfClosing {
					close := rawTextClose(lower, name, i)
					if close < 0 {
						i = len(body)
					} else if gt := strings.IndexByte(
						body[close:], '>'); gt >= 0 {
						i = close + gt + 1
					} else {
						i = len(body)
					}
				}
				continue
			}
		}
		if templateDepth == 0 && rawTextElements[name] &&
			(inSelect || framesetDepth > 0 || framesetDone) &&
			name != "script" &&
			!(inSelect && name == "textarea") &&
			!((framesetDepth > 0 || framesetDone) && name == "noframes") {
			continue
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
		if inSelect {
			switch name {
			case "script", "input", "keygen", "textarea", "table":
				if name != "script" {
					inSelect = false
				}
				fn(htmlTag{name: name, attrs: attrs, content: content})
			case "template":
				templateDepth = 1
			case "select":
				inSelect = false
			}
			continue
		}
		if framesetDepth > 0 || framesetDone {
			switch name {
			case "script":
				fn(htmlTag{name: name, attrs: attrs, content: content})
			case "frame", "frameset":
				if framesetDepth > 0 {
					if name == "frameset" {
						framesetDepth++
					}
					fn(htmlTag{name: name, attrs: attrs, content: content})
				}
			}
			continue
		}
		if name == "template" {
			templateDepth = 1
			continue
		}
		if name == "select" {
			inSelect = true
		}
		if name == "frameset" {
			framesetDepth = 1
		}
		if (name == "svg" || name == "math") && !selfClosing {
			stack = append(stack, foreignCtx{name: name})
		}
		fn(htmlTag{name: name, attrs: attrs, content: content})
	}
}

// commentEnd returns the offset and length of the
// earliest comment terminator ("-->" or "--!>") in s.
func commentEnd(s string) (int, int) {
	end, term := strings.Index(s, "-->"), 3
	if bang := strings.Index(s, "--!>"); bang >= 0 &&
		(end < 0 || bang < end) {
		end, term = bang, 4
	}
	return end, term
}

// scriptClose finds the </script> that really ends a
// script element, honouring the script-data escaped and
// double-escaped states: inside <!-- <script> ... the
// first </script> only exits double-escape, so markup
// quoted after it is still script text.
func scriptClose(lower string, from int) int {
	escaped, double := false, false
	for i := from; i < len(lower); i++ {
		switch {
		case strings.HasPrefix(lower[i:], "<!-->"):
			// Abrupt comment close exits escape at once.
			if escaped && !double {
				escaped = false
			}
			i += 4
		case strings.HasPrefix(lower[i:], "<!--->"):
			if escaped && !double {
				escaped = false
			}
			i += 5
		case strings.HasPrefix(lower[i:], "<!--"):
			if !double {
				escaped = true
			}
			i += 3
		case strings.HasPrefix(lower[i:], "-->"):
			if escaped && !double {
				escaped = false
			}
			i += 2
		case strings.HasPrefix(lower[i:], "</script") &&
			tagNameBoundary(lower, i+8):
			if double {
				double = false
				i += 7
				continue
			}
			return i
		case strings.HasPrefix(lower[i:], "<script") &&
			tagNameBoundary(lower, i+7):
			if escaped && !double {
				double = true
			}
			i += 6
		}
	}
	return -1
}

// tagNameBoundary reports whether the byte at i ends a
// tag name the way the HTML tokenizer ends it.
func tagNameBoundary(s string, i int) bool {
	return i >= len(s) || s[i] == ' ' || s[i] == '\t' ||
		s[i] == '\n' || s[i] == '\f' || s[i] == '\r' ||
		s[i] == '/' || s[i] == '>'
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
func rawTextClose(lower, name string, from int) int {
	if name == "script" {
		return scriptClose(lower, from)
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
		name := strings.ToLower(s[start:i])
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
	host = foldHostIDNA(strings.ToLower(host))
	if strings.HasSuffix(host, "..") {
		// A double trailing dot is a distinct domain,
		// not the IPv4 or single-dot origin.
		return host
	}
	host = strings.TrimSuffix(host, ".")
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	if ip := net.ParseIP(host); ip != nil {
		// IPv6 spellings fold ([0:0::1] == [::1]); an
		// IPv4-mapped address stays distinct from the
		// plain IPv4 origin.
		if v4 := ip.To4(); v4 != nil && strings.Contains(host, ":") {
			return "::ffff:" + v4.String()
		}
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
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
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
// byte length so indices align with the original.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Foreign-content (svg/math) handling, wave9 BQ,
// mirroring basetag: elements inside svg/math are not
// HTML elements (an SVG <script src> / <link> / MathML
// <a> loads nothing), while integration-point and
// breakout descendants are HTML again. An SVG <a> is a
// real link and an SVG <script> loads via href.
type foreignCtx struct {
	name        string
	integration bool
}

func foreignRootOf(stack []foreignCtx) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].integration {
			return ""
		}
		if stack[i].name == "svg" || stack[i].name == "math" {
			return stack[i].name
		}
	}
	return ""
}

var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "meta": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.Trim(attrs["encoding"], " \t\n\f\r"))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

func isBreakout(name string, attrs map[string]string) bool {
	if breakoutElements[name] {
		return true
	}
	if name == "font" {
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return false
}

func popForeign(stack []foreignCtx, name string) []foreignCtx {
	for k := len(stack) - 1; k >= 0; k-- {
		if stack[k].name == name {
			return stack[:k]
		}
	}
	return stack
}
