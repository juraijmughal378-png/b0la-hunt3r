package styleguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-28: image-set() string-form references.
// image-set("x.png" 1x) (and -webkit-image-set) is a
// fetched image reference with no url() token, so the
// url scan never judged it: an http string on an https
// page is the same mixed content, and a javascript:
// string the same dangerous shape, as the url() forms.

var imageSetRe = regexp.MustCompile(
	`(?is)(?:^|[^a-zA-Z0-9_-])(?:-webkit-)?image-set\(`)
var placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")

// imageSetStringRefs returns the string-literal image
// options of every image-set() in lexed CSS. A literal
// inside url(...) is the url scan's (already judged, not
// double-counted) and a literal inside type(...) is a
// MIME type, not a reference.
func imageSetStringRefs(css string, literals []string) []string {
	var refs []string
	for _, loc := range imageSetRe.FindAllStringIndex(css, -1) {
		start := loc[1] // just after '('
		depth := 1
		end := len(css)
		for i := start; i < len(css); i++ {
			switch css[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i
					i = len(css)
				}
			}
		}
		inner := css[start:end]
		for _, m := range placeholderRe.FindAllStringSubmatchIndex(inner, -1) {
			before := strings.TrimRight(inner[:m[0]], " \t\n\f\r")
			lower := asciiLower(before)
			if strings.HasSuffix(lower, "url(") ||
				strings.HasSuffix(lower, "type(") {
				continue
			}
			if ref := cssRef(literals, inner[m[2]:m[3]], ""); ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	return refs
}
