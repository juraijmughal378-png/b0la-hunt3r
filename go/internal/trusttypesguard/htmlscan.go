package trusttypesguard

import (
	"html"
	"strings"
)

// HTML surface (hardening wave 40, shared in shape with
// the sibling HTML guards): only real elements are
// scanned. Comments, template and foreign (svg/math)
// content and the raw/RCDATA content of script, style,
// textarea, title, noscript and friends are inert — a
// meta policy spelled there enforces nothing and must
// not suppress a missing-policy verdict or invent an
// unsafe shape. Attribute names match exactly (data-*
// lookalikes never pose as the real attribute), quoted
// values are consumed whole and entity-decoded, the
// first duplicate attribute wins, and a ">" inside a
// quoted value does not truncate the tag.

type htmlTag struct {
	name  string
	attrs map[string]string
	// inHead reports the tag sits where head content
	// belongs: before any body content starts. A meta
	// CSP there is delivered; one in body content is
	// ignored by browsers.
	inHead bool
}

// headElements may appear before body content without
// starting the body; any other start tag (or non-space
// text) starts it, after which meta policies are inert.
var headElements = map[string]bool{
	"html": true, "head": true, "base": true, "link": true,
	"meta": true, "title": true, "style": true, "script": true,
	"noscript": true, "noframes": true, "template": true,
	"basefont": true, "bgsound": true,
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
	// Inert contexts nest on a stack, not counters: a
	// misnested close (</template> around an open <svg>)
	// pops everything up to its match, as the tree
	// builder does (2026-12-29c, cspguard wave15 parity).
	var stack []string
	depthOf := func(names ...string) int {
		n := 0
		for _, frame := range stack {
			for _, name := range names {
				if frame == name {
					n++
				}
			}
		}
		return n
	}
	templateDepth := func() int { return depthOf("template") }
	foreignDepth := func() int { return depthOf("svg", "math") }
	bodyStarted := false
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		if templateDepth() == 0 && foreignDepth() == 0 &&
			strings.TrimSpace(body[i:i+j]) != "" {
			bodyStarted = true // text starts the body
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			// Abrupt closings <!--> and <!---> are complete
			// comments; --!> also closes one. Missing these
			// swallowed a real meta policy after them.
			rest := body[i+4:]
			switch {
			case strings.HasPrefix(rest, ">"):
				i += 5
			case strings.HasPrefix(rest, "->"):
				i += 6
			default:
				end := strings.Index(rest, "-->")
				if bang := strings.Index(rest, "--!>"); bang >= 0 &&
					(end < 0 || bang < end) {
					i += 4 + bang + 4
					continue
				}
				if end < 0 {
					return // unterminated comment: rest is inert
				}
				i += 4 + end + 3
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
			switch name {
			case "body", "html", "frameset":
				bodyStarted = true
			case "template", "svg", "math":
				for d := len(stack) - 1; d >= 0; d-- {
					if stack[d] == name {
						stack = stack[:d]
						break
					}
				}
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		if rawTextElements[name] && foreignDepth() == 0 {
			if templateDepth() == 0 && !headElements[name] {
				bodyStarted = true
			}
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
		if templateDepth() > 0 || foreignDepth() > 0 {
			switch name {
			case "template":
				stack = append(stack, name)
			case "svg", "math":
				if !selfClosing {
					stack = append(stack, name)
				}
			}
			continue
		}
		switch name {
		case "template":
			stack = append(stack, name)
			continue
		case "svg", "math":
			bodyStarted = true
			if !selfClosing {
				stack = append(stack, name)
			}
			continue
		}
		inHead := !bodyStarted
		if !headElements[name] {
			bodyStarted = true
		}
		fn(htmlTag{name: name, attrs: attrs, inHead: inHead})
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
	// Control bytes (ESC included) become spaces and
	// zero-width/BOM vanish, so a label cannot inject an
	// ANSI sequence or fake line into a rendered detail
	// or split one identity by invisible padding.
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// cleanMethod normalises a recorded method: control bytes
// vanish (a NUL inside PO\x00ST is recording noise, not a
// different method), whitespace collapses, upper case.
func cleanMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(strings.Join(strings.Fields(method), " "))
}

// isFormatRune reports invisible format characters
// (zero-width, BOM, bidi controls, word joiner) that
// must not split one identity/method or spoof a detail.
func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200d || r == 0xfeff ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2066 && r <= 0x2069 || r == 0x2060
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line,
// and drops invisible format characters.
func cleanSegment(seg string) string {
	var b strings.Builder
	for _, r := range seg {
		switch {
		case isFormatRune(r):
		case r < 0x20 || r == 0x7f:
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[byte(r)>>4])
			b.WriteByte(hex[byte(r)&0xf])
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
