package webmanifest

import (
	"html"
	"strings"
)

// This file is the hardening-wave HTML surface shared in
// shape with the other HTML guards (wave 14 copy): only real elements
// are scanned. Comments, template content and the raw /
// RCDATA content of script/style/textarea/title/
// noscript (and friends) are inert, attribute names match exactly with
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
	"noembed": true, "noframes": true, "noscript": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order. Tags inside
// svg/math foreign content are not HTML elements (a
// <link> there fetches no manifest, a <base> there
// retargets nothing) and are suppressed until an
// integration point, a breakout element or the foreign
// element's close restores HTML parsing (wave 18 AV).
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
			end := commentEnd(body, i)
			if end < 0 {
				return // unterminated comment: rest is inert
			}
			i = end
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
		// The tag name runs to whitespace, "/" or ">":
		// <link:foo> is an unknown element, not a
		// link (review 2026-12-29c).
		if start < k {
			for k < len(body) && !isHTMLSpace(body[k]) &&
				body[k] != '/' && body[k] != '>' && body[k] != 0 {
				k++
			}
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
				for k := len(stack) - 1; k >= 0; k-- {
					if stack[k].name == name {
						stack = stack[:k]
						break
					}
				}
			}
			continue
		}
		consumeRaw := func() string {
			if !rawTextElements[name] || selfClosing && inForeign() {
				return ""
			}
			close := rawTextClose(lower, name, i)
			if close < 0 {
				content := body[i:]
				i = len(body)
				return content
			}
			content := body[i:close]
			if gt := strings.IndexByte(body[close:], '>'); gt < 0 {
				i = len(body)
			} else {
				i = close + gt + 1
			}
			return content
		}
		if templateDepth > 0 {
			consumeRaw()
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if inForeign() {
			switch {
			case isIntegrationPoint(name, attrs):
				if !selfClosing {
					stack = append(stack, context{name: name, integration: true})
				}
				continue
			case breakoutElements[name] ||
				name == "font" && (hasAttr(attrs, "color") ||
					hasAttr(attrs, "face") || hasAttr(attrs, "size")):
				stack = nil // breakout: HTML again
			default:
				if (name == "svg" || name == "math") && !selfClosing {
					stack = append(stack, context{name: name})
				}
				if name == "script" || name == "style" {
					consumeRaw()
				}
				continue // foreign element: never an HTML link/base
			}
		}
		if name == "plaintext" {
			return
		}
		content := consumeRaw()
		if name == "template" {
			templateDepth = 1
			continue
		}
		if name == "svg" || name == "math" {
			if !selfClosing {
				stack = append(stack, context{name: name})
			}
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
// entity-decoded), the index just past ">" and whether
// the tag is self-closing (a "/>" between attributes; a
// slash ending an unquoted value is value text), or -1
// if the tag never closes.
func parseTagAttrs(s string, i int) (map[string]string, int, bool) {
	attrs := map[string]string{}
	for i < len(s) {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return nil, -1, false
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '>' {
			return attrs, i + 2, true
		}
		if s[i] == '/' {
			i++ // stray slash: reconsume in before-attribute-name
			continue
		}
		if s[i] == '>' {
			return attrs, i + 1, false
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

// commentEnd returns the index just past the comment
// starting at i ("<!--"), or -1 if it never closes.
// Browsers also end comments abruptly (<!--> and <!--->)
// and on the incorrectly-closed --!> (wave 61); a single
// scan for "--" keeps many-comment bodies linear.
func commentEnd(s string, i int) int {
	rest := i + 4
	if rest < len(s) && s[rest] == '>' {
		return rest + 1
	}
	if rest+1 < len(s) && s[rest] == '-' && s[rest+1] == '>' {
		return rest + 2
	}
	for j := rest; ; {
		k := strings.Index(s[j:], "--")
		if k < 0 {
			return -1
		}
		k += j
		if k+2 < len(s) && s[k+2] == '>' {
			return k + 3
		}
		if k+3 < len(s) && s[k+2] == '!' && s[k+3] == '>' {
			return k + 4
		}
		j = k + 1 // overlap: ---> still closes
	}
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices align with the original
// (strings.ToLower shrinks e.g. Kelvin signs and would
// shift every later offset).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// breakoutElements pop out of svg/math foreign content
// back to HTML when a browser meets them there.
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

func hasAttr(attrs map[string]string, name string) bool {
	_, ok := attrs[name]
	return ok
}

// isIntegrationPoint reports HTML integration points and
// MathML text integration points inside foreign content.
func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := asciiLower(strings.Trim(attrs["encoding"], " \t\n\f\r"))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}
