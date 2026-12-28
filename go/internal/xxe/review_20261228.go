package xxe

import (
	"regexp"
	"strings"
)

// externalIncludeRe matches an XInclude/XSLT inclusion
// element carrying an href: <xi:include href=...>,
// <xsl:include href=...>, <xsl:import href=...>. The
// processor fetches the named document, which is the
// same external-reference surface as an external entity
// (review 2026-12-28).
var externalIncludeRe = regexp.MustCompile(
	`(?i)^<([a-z_][a-z0-9_.-]*):(include|import)(?:[ \t\r\n][^>]*)?[ \t\r\n]href[ \t\r\n]*=`)

// isExternalInclude reports whether one element tag is an
// inclusion element. The conventional xi/xsl prefixes
// count as spelled; any other prefix must be bound in
// the document to the XInclude or XSLT namespace, so a
// same-named element in an unrelated vocabulary (a
// templating <t:include href>) stays quiet.
func isExternalInclude(body, tag string) bool {
	m := externalIncludeRe.FindStringSubmatch(tag)
	if m == nil {
		return false
	}
	prefix, local := strings.ToLower(m[1]), strings.ToLower(m[2])
	if prefix == "xi" && local == "include" {
		return true
	}
	if prefix == "xsl" {
		return true
	}
	lower := asciiLower(body)
	decl := "xmlns:" + prefix + "="
	for start := 0; ; {
		i := strings.Index(lower[start:], decl)
		if i < 0 {
			return false
		}
		rest := lower[start+i+len(decl):]
		if strings.HasPrefix(rest, "\"http://www.w3.org/2001/xinclude\"") ||
			strings.HasPrefix(rest, "'http://www.w3.org/2001/xinclude'") ||
			strings.HasPrefix(rest, "\"http://www.w3.org/1999/xsl/transform\"") ||
			strings.HasPrefix(rest, "'http://www.w3.org/1999/xsl/transform'") {
			return true
		}
		start += i + len(decl)
	}
}
