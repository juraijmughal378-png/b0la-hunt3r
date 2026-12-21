package sessionvalues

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
// quoted value does not truncate the tag. An element
// inside svg/math foreign content is an unknown element
// there, not an HTML field, until a breakout element or
// an integration point makes the content HTML again
// (basetag wave-11 shape).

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

// breakoutElements pop out of svg/math foreign content
// back to HTML when a browser meets them there (meta
// included, input not: an svg <input> stays foreign).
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

// isIntegrationPoint reports HTML integration points and
// MathML text integration points inside foreign content.
// Title is absent: the scanner consumes it as RCDATA, so
// its content is inert here either way.
func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.Trim(attrs["encoding"], " \t\n\f\r"))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

// scanTags calls fn for every start tag outside comments,
// template content and svg/math foreign content, in
// document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	type context struct {
		name        string
		integration bool
	}
	var stack []context
	inForeign := func() bool {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].integration {
				return false
			}
			if stack[i].name == "svg" || stack[i].name == "math" {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i:]
			switch {
			case strings.HasPrefix(rest, "<!-->"):
				i += len("<!-->") // abrupt closing
			case strings.HasPrefix(rest, "<!--->"):
				i += len("<!--->") // abrupt closing
			default:
				end := commentEnd(body, i+4)
				if end < 0 {
					return // unterminated: rest is inert
				}
				i = end
			}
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
			} else if templateDepth == 0 {
				for m := len(stack) - 1; m >= 0; m-- {
					if stack[m].name == name {
						stack = stack[:m]
						break
					}
				}
			}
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
		if name == "template" {
			templateDepth = 1
			continue
		}
		if inForeign() {
			switch {
			case breakoutElements[name] ||
				name == "font" && (hasAttr(attrs, "color") ||
					hasAttr(attrs, "face") || hasAttr(attrs, "size")):
				stack = nil // breakout: HTML again
			case name == "svg" || name == "math":
				if !selfClosing {
					stack = append(stack, context{name: name})
				}
				continue
			case isIntegrationPoint(name, attrs):
				if !selfClosing {
					stack = append(stack,
						context{name: name, integration: true})
				}
				continue
			default:
				continue // foreign element: never a field
			}
		} else if name == "svg" || name == "math" {
			if !selfClosing {
				stack = append(stack, context{name: name})
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		fn(htmlTag{name: name, attrs: attrs, content: content})
	}
}

func hasAttr(attrs map[string]string, name string) bool {
	_, ok := attrs[name]
	return ok
}

// commentEnd returns the index just past a comment close
// (--> or the incorrectly-closed --!>) at or after from,
// or -1 if the comment never closes.
func commentEnd(body string, from int) int {
	plain := strings.Index(body[from:], "-->")
	bang := strings.Index(body[from:], "--!>")
	switch {
	case plain < 0 && bang < 0:
		return -1
	case bang >= 0 && (plain < 0 || bang < plain):
		return from + bang + len("--!>")
	default:
		return from + plain + len("-->")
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
// entity-decoded), the index just past ">" (or -1 if the
// tag never closes), and whether it spelled a
// self-closing "/>" outside any quoted value.
func parseTagAttrs(s string, i int) (map[string]string, int, bool) {
	attrs := map[string]string{}
	selfClosing := false
	for i < len(s) {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			if s[i] == '/' && i+1 < len(s) && s[i+1] == '>' {
				selfClosing = true
			}
			i++
		}
		if i >= len(s) {
			return nil, -1, false
		}
		if s[i] == '>' {
			return attrs, i + 1, selfClosing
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
