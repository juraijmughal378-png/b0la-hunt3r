package pointerlockguard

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
