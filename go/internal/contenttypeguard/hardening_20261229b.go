package contenttypeguard

import "regexp"

// Second pass 2026-12-29: <math> alone is MathML, but
// an <annotation-xml encoding="text/html"> child is an
// HTML integration point (third pass: so is
// encoding="application/xhtml+xml", the parser's other
// integration-point value) —
// HTML integration point — markup inside it parses as
// HTML, script included — so the body shapes as HTML,
// not xml. The encoding value may be entity-spelled
// (text&#47;html), as the HTML parser decodes it.
var h29bAnnotationHTMLRe = regexp.MustCompile(
	`(?i)<annotation-xml\b[^>]*\bencoding\s*=\s*(?:"(?:text(?:/|&#0*47;|&#x0*2f;)html|application(?:/|&#0*47;|&#x0*2f;)xhtml\+xml)"|'(?:text(?:/|&#0*47;|&#x0*2f;)html|application(?:/|&#0*47;|&#x0*2f;)xhtml\+xml)'|(?:text/html|application/xhtml\+xml)(?:[\s/>]|$))`)

func h29bMathAnnotationHTML(s string) bool {
	if len(s) > 8192 {
		s = s[:8192]
	}
	return h29bAnnotationHTMLRe.MatchString(s)
}
