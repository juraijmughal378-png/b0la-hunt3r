package autocompleteguard

import "strings"

// Wave 9 (2026-12-30): form/input/button/fieldset/
// legend inside SVG or MathML foreign content are
// unknown foreign elements, not form controls — never
// submitted or autofilled. blankForeignFields replaces
// those tags with spaces (offsets preserved) so the
// form/input scans never see them, while HTML
// integration points (SVG foreignObject/desc/title,
// MathML annotation-xml with an HTML encoding, MathML
// text integration points mi/mo/mn/ms/mtext) and
// breakout tags (div, p, br, … pop the foreign
// elements and reprocess as HTML) keep their real
// fields. Runs after stripNonExecutable, so comments,
// raw text and template content are already gone; tag
// scanning is quote-aware so lookalikes inside an
// attribute value stay inert.
func blankForeignFields(body string) string {
	if !strings.Contains(strings.ToLower(body), "<svg") &&
		!strings.Contains(strings.ToLower(body), "<math") {
		return body
	}
	type frame struct {
		name        string
		ns          string // "svg", "math", or "" for HTML
		integration bool
	}
	var stack []frame
	out := []byte(body)
	blank := func(start, end int) {
		for i := start; i < end; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	foreignNS := func() string {
		if len(stack) == 0 {
			return ""
		}
		top := stack[len(stack)-1]
		if top.integration {
			return ""
		}
		return top.ns
	}
	for i := 0; i < len(body); {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		start := i + lt
		j := start + 1
		closing := false
		if j < len(body) && body[j] == '/' {
			closing = true
			j++
		}
		if j >= len(body) || !isASCIILetter(body[j]) {
			i = start + 1
			continue
		}
		nameStart := j
		for j < len(body) && !isAttrSpace(body[j]) &&
			body[j] != '/' && body[j] != '>' {
			j++
		}
		name := strings.ToLower(body[nameStart:j])
		// Find the tag end, stepping over quoted values.
		end := j
		var quote byte
		for end < len(body) {
			c := body[end]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			end++
		}
		if end >= len(body) {
			break
		}
		end++ // past '>'
		tag := body[start:end]
		selfClosing := strings.HasSuffix(
			strings.TrimRight(tag[:len(tag)-1], " \t\n\f\r"), "/")
		i = end

		if closing {
			if foreignNS() != "" && isFieldTag(name) {
				blank(start, end)
			}
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k].name == name {
					stack = stack[:k]
					break
				}
			}
			continue
		}

		ns := foreignNS()
		if ns != "" && isBreakoutTag(name, tag) {
			// Breakout: pop the foreign elements and
			// reprocess this tag as HTML below.
			for len(stack) > 0 && !stack[len(stack)-1].integration &&
				stack[len(stack)-1].ns != "" {
				stack = stack[:len(stack)-1]
			}
			ns = ""
		}
		if ns != "" {
			if isFieldTag(name) {
				blank(start, end)
			}
			if selfClosing {
				continue // acknowledged in foreign content
			}
			fr := frame{name: name, ns: ns}
			switch {
			case ns == "svg" && (name == "foreignobject" ||
				name == "desc" || name == "title"):
				fr.integration = true
			case ns == "math" && (name == "mi" || name == "mo" ||
				name == "mn" || name == "ms" || name == "mtext"):
				fr.integration = true
			case ns == "math" && name == "annotation-xml":
				enc := strings.ToLower(trimASCII(
					parseAttrs(tag)["encoding"]))
				if enc == "text/html" ||
					enc == "application/xhtml+xml" {
					fr.integration = true
				}
			case name == "svg" || name == "math":
				fr.ns = name
			}
			stack = append(stack, fr)
			continue
		}
		// HTML content (top level or an integration
		// point): svg/math open foreign content; other
		// non-void elements are tracked so their end
		// tags cannot pop a foreign frame below them.
		// A self-closing flag on an HTML element is
		// ignored by the parser; on svg/math it is
		// acknowledged.
		if name == "svg" || name == "math" {
			if !selfClosing {
				stack = append(stack, frame{name: name, ns: name})
			}
			continue
		}
		if !isVoidTag(name) {
			stack = append(stack, frame{name: name})
		}
	}
	return string(out)
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isFieldTag(name string) bool {
	switch name {
	case "form", "input", "button", "fieldset", "legend":
		return true
	}
	return false
}

func isVoidTag(name string) bool {
	switch name {
	case "area", "base", "br", "col", "embed", "hr", "img",
		"input", "link", "meta", "param", "source", "track",
		"wbr":
		return true
	}
	return false
}

// isBreakoutTag reports the HTML parser's foreign-
// content breakout start tags; font breaks out only
// with a color, face or size attribute.
func isBreakoutTag(name, tag string) bool {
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
		attrs := parseAttrs(tag)
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return false
}
