package cspreportguard

import (
	"html"
	"strings"
)

// HTML surface (hardening wave 53, same shape as the
// sibling HTML guards): only real elements are scanned.
// Comments, template and foreign (svg/math) content and
// the raw/RCDATA content of script, style, textarea,
// title, noscript and friends are inert — a meta policy
// spelled there enforces nothing and must not invent a
// loud endpoint or hide the unjudgeable blind spot.
// Attribute names match exactly (data-* lookalikes never
// pose as the real attribute), quoted values are
// consumed whole and entity-decoded, the first duplicate
// attribute wins, and a ">" inside a quoted value does
// not truncate the tag.

type htmlTag struct {
	name  string
	attrs map[string]string
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true, "noscript": true,
}

// scanTags calls fn for every start tag outside comments,
// template and foreign content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	if !strings.Contains(body, "<") {
		return
	}
	lower := asciiLower(body)
	templateDepth := 0
	foreignDepth := 0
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
		attrs, end, selfClosing := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		i = end
		if closing {
			switch name {
			case "template":
				if templateDepth > 0 {
					templateDepth--
				}
			case "svg", "math":
				if foreignDepth > 0 {
					foreignDepth--
				}
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		if rawTextElements[name] && foreignDepth == 0 {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				return // rest is raw text
			}
			gt := strings.IndexByte(body[close:], '>')
			if gt < 0 {
				return
			}
			i = close + gt + 1
			continue
		}
		if templateDepth > 0 || foreignDepth > 0 {
			switch name {
			case "template":
				if foreignDepth == 0 {
					templateDepth++
				}
			case "svg", "math":
				if !selfClosing {
					foreignDepth++
				}
			}
			continue
		}
		switch name {
		case "template":
			templateDepth = 1
			continue
		case "svg", "math":
			if !selfClosing {
				foreignDepth = 1
			}
			continue
		}
		fn(htmlTag{name: name, attrs: attrs})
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
// entity-decoded), the index just past ">", and whether
// the tag spelled a self-closing "/>" — or end -1 if the
// tag never closes.
func parseTagAttrs(s string, i int) (map[string]string, int, bool) {
	attrs := map[string]string{}
	selfClosing := false
	for i < len(s) {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return nil, -1, false
		}
		if s[i] == '>' {
			return attrs, i + 1, selfClosing
		}
		if s[i] == '/' {
			// A solidus before an attribute name is a
			// parse error browsers recover from by
			// continuing with the attribute; only "/>"
			// is the self-closing spelling.
			j := i + 1
			for j < len(s) && isHTMLSpace(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '>' {
				return attrs, j + 1, true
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

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// cleanIdentity normalises an identity label for
// aggregation and Detail: surrounding/internal whitespace
// (including newlines) collapses, so padding cannot split
// one identity or inject a fake detail line. An empty
// result is not an identity.
func cleanIdentity(label string) string {
	return strings.Join(strings.Fields(label), " ")
}

// cleanMethod normalises a recorded method: control bytes
// vanish (a NUL inside PO\x00ST is recording noise, not a
// different method), whitespace collapses, upper case.
func cleanMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(strings.Join(strings.Fields(method), " "))
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	if !strings.ContainsAny(seg, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return seg
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// containsFold reports whether s contains the ASCII
// needle, case-insensitively, without allocating a
// lower-cased copy of s. It is the keyword prefilter
// before the tag scan and the HTML sniff.
func containsFold(s, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(s) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		j := 0
		for j < len(needle) {
			a, b := s[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				break
			}
			j++
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}
