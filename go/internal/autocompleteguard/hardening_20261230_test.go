package autocompleteguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 9 (2026-12-30): form/input inside SVG or MathML
// foreign content are unknown foreign elements, not a
// form or field — never submitted or autofilled, so a
// loud via-GET verdict there is a false signal. HTML
// integration points (foreignObject, annotation-xml
// with an HTML encoding, MathML text integration
// points) and breakout tags still carry real fields.
func TestHardening20261230ForeignContentFields(t *testing.T) {
	for _, body := range []string{
		`<svg><form method="get"><input name="ssn" autocomplete="off"></form></svg>`,
		`<math><form method="get"><input name="ssn" autocomplete="off"></form></math>`,
		`<form method="get"><svg><input name="ssn" autocomplete="off"></svg></form>`,
		`<math><annotation-xml encoding="application/mathml+xml"><form method="get"><input name="ssn" autocomplete="off"></form></annotation-xml></math>`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/pay", body),
		}); len(entries) != 0 {
			t.Errorf("foreign field flagged %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<form method="get"><input name="ssn" autocomplete="off"></form>`,
		`<svg><foreignObject><form method="get"><input name="ssn" autocomplete="off"></form></foreignObject></svg>`,
		`<math><annotation-xml encoding="text/html"><form method="get"><input name="ssn" autocomplete="off"></form></annotation-xml></math>`,
		`<math><mtext><form method="get"><input name="ssn" autocomplete="off"></form></mtext></math>`,
		`<svg><div><form method="get"><input name="ssn" autocomplete="off"></form></div></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/pay", body),
		})
		if e, ok := verdicts(entries)[VerdictSensitiveViaGet]; !ok || !e.Loud {
			t.Errorf("real field missed %q: %+v, want loud via-get", body, entries)
		}
	}
}
