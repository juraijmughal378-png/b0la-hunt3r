package presentationguard

import (
	"net/url"
	"strings"
)

// Wave-O review (2026-12-28): executable URL surfaces the
// extractJS scan missed — an iframe srcdoc document and
// javascript: URLs on activating element/attribute pairs
// (a/area href, form action, button/input formaction,
// iframe/frame src). The same attributes elsewhere, and a
// srcdoc sandboxed without allow-scripts, are inert.

func extractJS(body string) []string { return extractJSAt(body, 0) }

func appendExecutableURLAttrs(out []string, name string,
	attrs map[string]string, depth int) []string {
	for _, attr := range []string{"href", "xlink:href", "action",
		"formaction", "src"} {
		value, ok := attrs[attr]
		if !ok || !executableURLAttr(name, attr) {
			continue
		}
		if code, ok := javascriptURLCode(value); ok {
			out = append(out, code)
		}
	}
	if name == "iframe" && depth < 3 && srcdocScriptsAllowed(attrs) {
		if srcdoc, ok := attrs["srcdoc"]; ok &&
			strings.HasPrefix(strings.TrimSpace(srcdoc), "<") {
			out = append(out, extractJSAt(srcdoc, depth+1)...)
		}
	}
	return out
}

func executableURLAttr(name, attr string) bool {
	switch attr {
	case "href", "xlink:href":
		return name == "a" || name == "area"
	case "action":
		return name == "form"
	case "formaction":
		return name == "button" || name == "input"
	case "src":
		return name == "iframe" || name == "frame"
	}
	return false
}

// javascriptURLCode extracts the code of a javascript: URL,
// percent-decoded as browsers decode it before running; URL
// parsing strips tab/newline anywhere and leading C0/space.
func javascriptURLCode(value string) (string, bool) {
	value = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	value = strings.TrimLeft(value, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	if len(value) < len("javascript:") ||
		!strings.EqualFold(value[:len("javascript:")], "javascript:") {
		return "", false
	}
	code := value[len("javascript:"):]
	if decoded, err := url.PathUnescape(code); err == nil {
		code = decoded
	}
	return code, true
}

func srcdocScriptsAllowed(attrs map[string]string) bool {
	sandbox, ok := attrs["sandbox"]
	if !ok {
		return true
	}
	for _, tok := range strings.Fields(strings.ToLower(sandbox)) {
		if tok == "allow-scripts" {
			return true
		}
	}
	return false
}

// isInertContent names elements whose content a browser
// never parses as executable markup (raw text / RCDATA),
// plus template and noscript (scripting enabled) content
// and plaintext, which makes the rest of the document text.
func isInertContent(name string) bool {
	switch name {
	case "style", "textarea", "title", "xmp", "noembed",
		"noframes", "iframe", "template", "noscript",
		"plaintext":
		return true
	}
	return false
}

// skipInertContent returns the index just past the matching
// close tag for inert content starting at i (template
// nesting counted; plaintext runs to EOF).
func skipInertContent(body, lower string, i int, name string) int {
	if name == "plaintext" {
		return len(body)
	}
	depth := 1
	for i < len(body) {
		close := strings.Index(lower[i:], "</"+name)
		if close < 0 {
			return len(body)
		}
		close += i
		after := close + 2 + len(name)
		if after < len(body) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(body[after])) {
			i = after
			continue
		}
		if name == "template" {
			// A nested <template> before this close
			// raises the depth.
			if open := strings.Index(lower[i:close], "<template"); open >= 0 {
				afterOpen := i + open + len("<template")
				if afterOpen >= len(body) ||
					strings.ContainsRune(" \t\n\f\r/>", rune(body[afterOpen])) {
					depth++
					i = afterOpen
					continue
				}
			}
		}
		gt := strings.IndexByte(body[close:], '>')
		if gt < 0 {
			return len(body)
		}
		i = close + gt + 1
		depth--
		if depth == 0 {
			return i
		}
	}
	return len(body)
}
