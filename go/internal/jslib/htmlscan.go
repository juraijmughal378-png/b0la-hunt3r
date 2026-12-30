package jslib

import (
	"html"
	"strings"
)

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
	// With scripting enabled, noscript content is
	// raw text and never executes (2026-12-28).
	"noscript": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	var stack []foreignCtx
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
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
				// <!doctype, <?pi, </>: bogus comment to ">".
				if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
					i += gt + 1
				} else {
					return
				}
			} else {
				i++ // stray "<" is text
			}
			continue
		}
		name := lower[start:k]
		if k < len(body) && !isHTMLSpace(body[k]) &&
			body[k] != '/' && body[k] != '>' {
			// Tag name continues (<script:foo>): unknown
			// element, not the element it prefixes.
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
			if foreignRootOf(stack) == "" {
				if name == "select" {
					inSelect = false
				}
				if name == "frameset" && framesetDepth > 0 {
					framesetDepth--
					if framesetDepth == 0 {
						framesetDone = true
					}
				}
			}
			stack = popForeign(stack, name)
			continue
		}
		root := foreignRootOf(stack)
		if name == "plaintext" && root == "" && !inSelect &&
			framesetDepth == 0 && !framesetDone {
			return
		}
		svgScript := false
		if root != "" {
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
			case root == "svg" && name == "script":
				// SVG script loads via href; src is inert.
				if href, ok := attrs["href"]; ok {
					attrs["src"] = href
				} else {
					delete(attrs, "src")
				}
				svgScript = true // fall through and emit
			default:
				if rawTextElements[name] && !selfClosing {
					i = skipRawText(lower, i, name)
				}
				continue
			}
		}
		if templateDepth == 0 {
			if inSelect && (name == "input" || name == "keygen" ||
				name == "textarea" || name == "table") {
				inSelect = false
			}
			switch {
			case name == "select" && framesetDepth == 0 && !framesetDone:
				inSelect = !inSelect
			case name == "frameset" && !inSelect && !framesetDone:
				framesetDepth++
			case (name == "svg" || name == "math") && !inSelect &&
				framesetDepth == 0 && !framesetDone && !selfClosing:
				stack = append(stack, foreignCtx{name: name})
			}
		}
		content := ""
		if rawTextElements[name] && !(svgScript && selfClosing) {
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

// skipRawText returns the index just past a raw-text
// element's closing tag (len(lower) if it never closes).
func skipRawText(lower string, from int, name string) int {
	close := rawTextClose(lower, name, from)
	if close < 0 {
		return len(lower)
	}
	gt := strings.IndexByte(lower[close:], '>')
	if gt < 0 {
		return len(lower)
	}
	return close + gt + 1
}

// asciiLower lower-cases ASCII only, preserving byte
// length so indices align with the original.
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
