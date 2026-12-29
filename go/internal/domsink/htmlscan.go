package domsink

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
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore most start tags; script (and template in
	// select, frame in frameset) is still processed.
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
			// Abruptly closed comments (<!--> and <!--->)
			// and the incorrect --!> close end the comment
			// in browsers; what follows is live markup.
			if strings.HasPrefix(body[i:], "<!-->") {
				i += 5
				continue
			}
			if strings.HasPrefix(body[i:], "<!--->") {
				i += 6
				continue
			}
			end := commentEnd(body[i+4:])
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
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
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
			continue
		}
		if name == "plaintext" {
			if inSelect || framesetDepth > 0 || framesetDone {
				continue
			}
			return
		}
		if templateDepth == 0 && rawTextElements[name] &&
			(inSelect || framesetDepth > 0 || framesetDone) &&
			name != "script" &&
			!(inSelect && name == "textarea") &&
			!((framesetDepth > 0 || framesetDone) && name == "noframes") {
			continue // ignored token; content stays in context
		}
		content := ""
		if rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			if name == "script" {
				close = scriptClose(lower, i)
			}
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
					inSelect = false // these pop the select
				}
				fn(htmlTag{name: name, attrs: attrs, content: content})
			case "template":
				templateDepth = 1
				fn(htmlTag{name: name, attrs: attrs, content: content})
			case "select":
				inSelect = false // nested select is an end tag
			}
			continue
		}
		if framesetDepth > 0 || framesetDone {
			switch name {
			case "script", "frame":
				// A script after the frameset ("after
				// frameset" mode) is ignored (2026-12-29c).
				if framesetDepth > 0 {
					fn(htmlTag{name: name, attrs: attrs, content: content})
				}
			case "frameset":
				if framesetDepth > 0 {
					framesetDepth++
					fn(htmlTag{name: name, attrs: attrs, content: content})
				}
			}
			continue
		}
		if name == "select" {
			inSelect = true
		}
		if name == "frameset" {
			framesetDepth = 1
		}
		if name == "template" {
			// The template element itself is live DOM
			// (its content is inert): emit it so its own
			// event handlers are seen (wave45).
			templateDepth = 1
			fn(htmlTag{name: name, attrs: attrs, content: content})
			continue
		}
		fn(htmlTag{name: name, attrs: attrs, content: content})
	}
}

// scriptClose finds a script element's close under the
// script-data escaped states (2026-12-29, speculationguard
// 2026-12-28c parity): after <!-- a nested <script>
// double-escapes, so the next </script> only ends the
// double escape and the text after it is still script
// content a browser runs; --> ends the escape, and
// <!--> / <!---> never enter it.
func scriptClose(lower string, from int) int {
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
				gt := strings.IndexByte(lower[pos:], '>')
				if gt < 0 {
					return -1
				}
				i = pos + gt + 1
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
// byte length so indexes stay valid for the original.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// commentEnd returns the index just past the first -->
// or --!> in s, or -1 if the comment never closes.
func commentEnd(s string) int {
	best := -1
	if i := strings.Index(s, "-->"); i >= 0 {
		best = i + 3
	}
	if i := strings.Index(s, "--!>"); i >= 0 && (best < 0 || i+4 < best) {
		best = i + 4
	}
	return best
}
