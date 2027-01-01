package contenttypeguard

import (
	"strconv"
	"strings"
)

// Second pass 2026-12-29: <math> alone is MathML, but
// an annotation-xml encoding="text/html" child is an
// HTML integration point (third pass: so is
// encoding="application/xhtml+xml", the parser's other
// integration-point value) —
// HTML integration point — markup inside it parses as
// HTML, script included — so the body shapes as HTML,
// not xml. The encoding value may be entity-spelled
// (text&#47;html), as the HTML parser decodes it.
//
// Lane D 2027-01-01 replaced the regex with a tag
// scanner: the parser decodes numeric references with
// or without the semicolon and for any character, not
// only the slash, and named references such as &sol;
// and &plus; — all of which the regex missed. In the
// other direction the regex fired on annotation-xml
// text inside comments, inside quoted attribute values,
// after the </math> close, and on a duplicate encoding
// attribute whose first (parser-kept) value was not an
// integration point. The scanner walks real tags,
// respecting quotes, comments and CDATA, tracks math
// nesting, and judges only the first encoding value.
func h29bMathAnnotationHTML(s string) bool {
	depth := 0
	// Text integration points (mi/mo/mn/ms/mtext): their
	// children parse as HTML, so an HTML element inside
	// one is live markup, and an svg element anywhere
	// inside math is live SVG (lane D 2027-01-01).
	integration := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '<')
		if j < 0 {
			return false
		}
		i += j
		rest := s[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			// Abrupt closers (<!-->, <!--->) end the
			// comment before any "-->" scan.
			if strings.HasPrefix(rest, "<!-->") {
				i += 5
			} else if strings.HasPrefix(rest, "<!--->") {
				i += 6
			} else if off, width := commentEnd(rest[4:]); off >= 0 {
				i += 4 + off + width
			} else {
				return false
			}
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			end := strings.Index(rest[9:], "]]>")
			if end < 0 {
				return false
			}
			i += 9 + end + 3
			continue
		}
		name, attrs, selfClosing, next, ok := scanTag(rest)
		if !ok {
			return false
		}
		i += next
		switch name {
		case "math":
			if !selfClosing {
				depth++
			}
		case "/math":
			depth--
			if depth <= 0 {
				return false
			}
		case "mi", "mo", "mn", "ms", "mtext":
			if depth >= 1 && !selfClosing {
				integration++
			}
		case "/mi", "/mo", "/mn", "/ms", "/mtext":
			if integration > 0 {
				integration--
			}
		case "svg":
			if depth >= 1 {
				return true
			}
		case "annotation-xml":
			if depth < 1 {
				continue
			}
			if value, present := attrs["encoding"]; present {
				switch strings.ToLower(decodeAttrRefs(value)) {
				case "text/html", "application/xhtml+xml":
					return true
				}
			}
		default:
			if integration > 0 && htmlTags[name] {
				return true
			}
		}
	}
	return false
}

// scanTag parses one tag at the head of s (which starts
// with '<'): its lower-cased name ("/name" for an end
// tag), first-wins attributes, whether it self-closes,
// and the offset just past '>'. Quoted attribute values
// may contain '>' and tag-shaped text. ok is false for
// text that is not a complete tag.
func scanTag(s string) (name string, attrs map[string]string, selfClosing bool, next int, ok bool) {
	i := 1
	endTag := false
	if i < len(s) && s[i] == '/' {
		endTag = true
		i++
	}
	start := i
	for i < len(s) && (isTagNameByte(s[i])) {
		i++
	}
	if i == start {
		// PI, doctype or bogus comment: skip to '>'
		// respecting quotes, with no name to judge.
		end := skipTagRest(s, 1)
		if end < 0 {
			return "", nil, false, 0, false
		}
		return "", nil, false, end, true
	}
	name = strings.ToLower(s[start:i])
	if endTag {
		name = "/" + name
	}
	attrs = map[string]string{}
	for i < len(s) {
		for i < len(s) && isMarkupSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '>' {
			return name, attrs, selfClosing, i + 1, true
		}
		if s[i] == '/' {
			if i+1 < len(s) && s[i+1] == '>' {
				return name, attrs, true, i + 2, true
			}
			i++
			continue
		}
		// Attribute name, then an optional =value.
		attrStart := i
		for i < len(s) && !isMarkupSpace(s[i]) &&
			s[i] != '=' && s[i] != '>' && s[i] != '/' {
			i++
		}
		attrName := strings.ToLower(s[attrStart:i])
		for i < len(s) && isMarkupSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isMarkupSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				quote := s[i]
				i++
				valueStart := i
				for i < len(s) && s[i] != quote {
					i++
				}
				if i >= len(s) {
					return "", nil, false, 0, false
				}
				value = s[valueStart:i]
				i++
			} else {
				valueStart := i
				for i < len(s) && !isMarkupSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[valueStart:i]
				// An unquoted value swallows a trailing
				// solidus in HTML (encoding=text/html/
				// is the value "text/html/"), so only a
				// value ending exactly at "/>" after a
				// quoted or absent value self-closes.
			}
		}
		if attrName != "" {
			if _, seen := attrs[attrName]; !seen {
				attrs[attrName] = value
			}
		}
	}
	return "", nil, false, 0, false
}

func isTagNameByte(c byte) bool {
	// ':' is part of the tag name in an HTML parser, so
	// <svg:svg> is not the svg element and <mi:mi> is
	// not a text integration point.
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == ':'
}

// skipTagRest returns the offset just past the next '>'
// at or after from, stepping over quoted runs, or -1.
func skipTagRest(s string, from int) int {
	var quote byte
	for i := from; i < len(s); i++ {
		switch {
		case quote != 0:
			if s[i] == quote {
				quote = 0
			}
		case s[i] == '"' || s[i] == '\'':
			quote = s[i]
		case s[i] == '>':
			return i + 1
		}
	}
	return -1
}

// decodeAttrRefs decodes the character references the
// HTML parser decodes in an attribute value that can
// spell an integration-point encoding: numeric
// references with or without the trailing semicolon,
// and the named references for the slash and plus.
func decodeAttrRefs(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(value); {
		if value[i] != '&' {
			b.WriteByte(value[i])
			i++
			continue
		}
		rest := value[i:]
		if strings.HasPrefix(rest, "&sol;") {
			b.WriteByte('/')
			i += len("&sol;")
			continue
		}
		if strings.HasPrefix(rest, "&plus;") {
			b.WriteByte('+')
			i += len("&plus;")
			continue
		}
		if len(rest) > 2 && rest[1] == '#' {
			j := 2
			base := 10
			if j < len(rest) && (rest[j] == 'x' || rest[j] == 'X') {
				base = 16
				j++
			}
			digitsStart := j
			for j < len(rest) && isDigitForBase(rest[j], base) {
				j++
			}
			if j > digitsStart {
				if n, err := strconv.ParseInt(rest[digitsStart:j], base, 32); err == nil &&
					n > 0 && n < 0x110000 && !(n >= 0xd800 && n < 0xe000) {
					b.WriteRune(rune(n))
					i += j
					if i < len(value) && value[i] == ';' {
						i++
					}
					continue
				}
			}
		}
		b.WriteByte('&')
		i++
	}
	return b.String()
}

func isDigitForBase(c byte, base int) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	return base == 16 &&
		(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F')
}
