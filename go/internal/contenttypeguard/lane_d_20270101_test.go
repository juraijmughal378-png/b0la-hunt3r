package contenttypeguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane D 2027-01-01: the MathML annotation-xml HTML
// integration point. The HTML parser decodes numeric
// character references in the encoding attribute with or
// without the trailing semicolon, and for any character,
// not only the slash — the regex only knew the
// semicolon slash spellings, so entity-spelled values
// shaped as plain xml and never went loud (false-clean).
// The mirror shapes are false-loud: the same text inside
// a comment, inside a quoted attribute value, after the
// </math> close, or as a duplicate encoding attribute
// (the parser keeps the first) is not an integration
// point at all.

func laneDLoud(t *testing.T, body string) bool {
	t.Helper()
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/upload/9", body, "text/plain; charset=utf-8"),
	})
	e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]
	return ok && e.Loud
}

func TestLaneDAnnotationXMLEntitySpellings(t *testing.T) {
	loud := []string{
		// Positive control: the plain spelling.
		`<math><annotation-xml encoding="text/html"><script>alert(1)</script></annotation-xml></math>`,
		// Numeric reference without the semicolon: the
		// parser still decodes it in an attribute value.
		`<math><annotation-xml encoding="text&#47html"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding="text&#x2fhtml"><script>alert(1)</script></annotation-xml></math>`,
		// Entity-spelled letters, not only the slash.
		`<math><annotation-xml encoding="&#116;ext/html"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding="text/ht&#109;l"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding='application/xhtml&#43;xml'><script>alert(1)</script></annotation-xml></math>`,
		// Named references for the slash and plus.
		`<math><annotation-xml encoding="text&sol;html"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding="application/xhtml&plus;xml"><script>alert(1)</script></annotation-xml></math>`,
		// Unquoted value, and a nested math element.
		`<math><annotation-xml encoding=text/html><script>alert(1)</script></annotation-xml></math>`,
		`<math><mi><math><annotation-xml encoding="text/html"><script>alert(1)</script></annotation-xml></math></mi></math>`,
	}
	for _, body := range loud {
		if !laneDLoud(t, body) {
			t.Errorf("entity-spelled integration point not loud: %q", body)
		}
	}

	quiet := []string{
		// Inside a comment: not markup.
		`<math><!-- <annotation-xml encoding="text/html"> --><mi>x</mi></math>`,
		// Inside a quoted attribute value of another tag.
		`<math><mi title="<annotation-xml encoding='text/html'>">x</mi></math>`,
		// After the math element closed.
		`<math><mi>x</mi></math><annotation-xml encoding="text/html">`,
		// Duplicate encoding: the parser keeps the first,
		// which is not an integration-point value.
		`<math><annotation-xml encoding="application/xml" encoding="text/html"><mi>x</mi></annotation-xml></math>`,
		// A non-integration encoding stays xml.
		`<math><annotation-xml encoding="application/mathml+xml"><mi>x</mi></annotation-xml></math>`,
	}
	for _, body := range quiet {
		if laneDLoud(t, body) {
			t.Errorf("non-integration shape judged loud: %q", body)
		}
	}
}

// An SVG body declared text/html is loud, but its Detail
// claimed an HTML-shaped body under a non-HTML type —
// the exact opposite of the recorded shape (html->svg).
// The sentence must stay true for both directions.
func TestLaneDSVGUnderHTMLTypeDetailHonesty(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/upload/9",
			`<svg onload=alert(1)>`, "text/html; charset=utf-8"),
	})
	e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]
	if !ok || !e.Loud {
		t.Fatalf("svg under text/html: %+v", entries)
	}
	if d := e.Detail(); strings.Contains(d, "non-HTML content type") {
		t.Fatalf("detail contradicts the html->svg shape: %q", d)
	}
	// Positive control: the classic direction stays loud
	// with the shape named.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/upload/9",
			`<html><script>alert(1)</script></html>`, "text/plain; charset=utf-8"),
	})
	e, ok = verdicts(entries)[VerdictHTMLBodyNonHTMLType]
	if !ok || !e.Loud || !strings.Contains(e.Detail(), "text->html") {
		t.Fatalf("html under text/plain: %+v detail %q", entries, e.Detail())
	}
}

// The annotation-xml encoding is not MathML's only HTML
// integration point: mi/mo/mn/ms/mtext are text
// integration points whose children parse as HTML, and
// an svg element nested in math is live SVG. Both
// shaped as plain xml, so neither went loud under a
// non-HTML type.
func TestLaneDMathTextIntegrationAndNestedSVG(t *testing.T) {
	loud := []string{
		`<math><mi><script>alert(1)</script></mi></math>`,
		`<math><mtext><img src=x onerror=alert(1)></mtext></math>`,
		`<math><svg onload=alert(1)></svg></math>`,
		`<math><mi><math><mi><script>alert(1)</script></mi></math></mi></math>`,
	}
	for _, body := range loud {
		if !laneDLoud(t, body) {
			t.Errorf("math integration shape not loud: %q", body)
		}
	}
	quiet := []string{
		`<math><mi>x</mi></math>`,
		// Colon-named elements are not the svg/mi
		// elements in an HTML parser.
		`<math><svg:svg onload=alert(1)></svg:svg></math>`,
		`<math><mi:mi><script>alert(1)</script></mi:mi></math>`,
		`<math><!-- <mi><script>alert(1)</script></mi> --><mi>x</mi></math>`,
		`<math><mi title="<script>">x</mi></math>`,
		`<math><annotation-xml encoding="application/mathml+xml"><mi>x</mi></annotation-xml></math>`,
	}
	for _, body := range quiet {
		if laneDLoud(t, body) {
			t.Errorf("plain math shape judged loud: %q", body)
		}
	}
}

// Duplicate Content-Type copies folded into one record
// by a proxy ("application/json, text/html") are the
// same ambiguity as duplicate records, which are judged
// each; the folded spelling was read as one invalid
// type and the loud shape was suppressed.
func TestLaneDCommaFoldedContentType(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/data", `{"ok":true}`,
			"application/json, text/html"),
	})
	if e, ok := verdicts(entries)[VerdictNonHTMLBodyHTMLType]; !ok || !e.Loud {
		t.Fatalf("comma-folded json+html over JSON body: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/upload/9",
			`<html><script>alert(1)</script></html>`,
			"text/html; charset=utf-8, text/plain"),
	})
	if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok || !e.Loud {
		t.Fatalf("comma-folded html+plain over HTML body: %+v", entries)
	}
	// Positive control: a comma inside a quoted parameter
	// is not a folded second type.
	entries = Analyze([]models.Exchange{
		page("https://api.example.test/data", `{"ok":true}`,
			`application/json; note=", text/html"`),
	})
	if e, ok := verdicts(entries)[VerdictNonHTMLBodyHTMLType]; ok && e.Loud {
		t.Fatalf("quoted comma invented a second type: %+v", entries)
	}
}
