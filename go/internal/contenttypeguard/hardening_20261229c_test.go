package contenttypeguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass 2026-12-29: an annotation-xml encoding of
// application/xhtml+xml is an HTML integration point
// exactly as text/html is (the HTML parser's two
// integration-point encoding values); markup inside it
// parses as HTML.
func TestHardening20261229cAnnotationXHTML(t *testing.T) {
	for _, body := range []string{
		`<math><annotation-xml encoding="application/xhtml+xml"><script>alert(1)</script></annotation-xml></math>`,
		`<math><annotation-xml encoding='APPLICATION/XHTML+XML'><img src=x onerror=alert(1)></annotation-xml></math>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok || !e.Loud {
			t.Errorf("missed annotation-xml xhtml %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<math><annotation-xml encoding="application/mathml+xml"><mi>x</mi></annotation-xml></math>`,
		`<math><annotation-xml encoding="text/html;charset=utf-8"><mi>x</mi></annotation-xml></math>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Errorf("control %q flagged html: %+v", body, entries)
		}
	}
}
