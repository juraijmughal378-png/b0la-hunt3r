package dirlisting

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
	"noembed": true, "noframes": true, "noscript": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	foreignDepth := 0 // inside svg/math: titles are tooltips
	var hiddenStack []string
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
		selfClosing := end >= 2 && body[end-2] == '/'
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if (name == "svg" || name == "math") && foreignDepth > 0 {
				foreignDepth--
			}
			for n := len(hiddenStack) - 1; n >= 0; n-- {
				if hiddenStack[n] == name {
					hiddenStack = hiddenStack[:n]
					break
				}
			}
			continue
		}
		// Hidden subtrees are inert (2026-12-28 wave-AK).
		if !selfClosing && !rawTextElements[name] &&
			!voidElements[name] &&
			(len(hiddenStack) > 0 || elementHidden(attrs)) {
			hiddenStack = append(hiddenStack, name)
		}
		if (name == "svg" || name == "math") && !selfClosing {
			foreignDepth++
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
		if templateDepth == 0 && foreignDepth == 0 &&
			len(hiddenStack) == 0 &&
			(name == "a" || name == "h1" || name == "h2" || name == "h3" || name == "h4" ||
				name == "h5" || name == "h6" || name == "caption") {
			// Capture inner markup so callers can read the
			// link/heading text (nested spans included).
			// An unclosed element runs to the next anchor
			// (browsers auto-close <a> there) or to EOF,
			// never swallowing sibling links (wave 36).
			close := rawTextClose(lower, name, i)
			limit := len(body)
			if close >= 0 {
				limit = close
			}
			if name == "a" {
				if next := nextStartTag(lower, "a", i); next >= 0 && next < limit {
					content = body[i:next]
					i = next
					fn(htmlTag{name: name, attrs: attrs, content: content})
					continue
				}
			}
			content = body[i:limit]
			if close >= 0 {
				gt := strings.IndexByte(body[close:], '>')
				if gt >= 0 {
					i = close + gt + 1
				} else {
					i = len(body)
				}
			} else {
				i = len(body)
			}
		}
		if templateDepth > 0 {
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if foreignDepth > 0 {
			continue
		}
		if len(hiddenStack) > 0 {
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

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input (strings.ToLower can change byte length:
// the Kelvin sign shrinks, dotted capital I grows, and
// offsets taken from the lowered copy then slice the
// original out of range).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// commentEnd returns the index just past the comment
// starting at i ("<!--"), or -1 if it never closes. The
// abrupt closings <!--> and <!---> are complete comments
// in HTML, and --!> also closes one (wave 36).
func commentEnd(body string, i int) int {
	if strings.HasPrefix(body[i:], "<!-->") {
		return i + 5
	}
	if strings.HasPrefix(body[i:], "<!--->") {
		return i + 6
	}
	best := -1
	for _, closer := range []string{"-->", "--!>"} {
		if j := strings.Index(body[i+4:], closer); j >= 0 {
			if end := i + 4 + j + len(closer); best < 0 || end < best {
				best = end
			}
		}
	}
	return best
}

// nextStartTag finds the next <name start tag at or after
// from (name followed by whitespace, / or >), or -1.
func nextStartTag(lower, name string, from int) int {
	needle := "<" + name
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
