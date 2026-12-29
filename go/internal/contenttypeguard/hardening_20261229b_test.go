package contenttypeguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second pass 2026-12-29: <math> alone is MathML, but
// an annotation-xml encoding="text/html" child is an
// HTML integration point — markup inside it parses as
// HTML (script included), so the body is an HTML shape
// under a non-HTML type, not plain xml.
func TestHardening20261229bMathAnnotationHTML(t *testing.T) {
	for _, body := range []string{
		`<math><annotation-xml encoding="text/html"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding='text/html'><img src=x onerror=alert(1)></annotation-xml></math>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok || !e.Loud {
			t.Errorf("missed annotation-xml html %q: %+v", body, entries)
		}
	}
	// Controls: plain MathML and a non-HTML encoding stay
	// non-HTML shapes.
	for _, body := range []string{
		`<math><mi>x</mi></math>`,
		`<math><annotation-xml encoding="application/mathml+xml"><mi>x</mi></annotation-xml></math>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Errorf("control %q flagged html: %+v", body, entries)
		}
	}
}
