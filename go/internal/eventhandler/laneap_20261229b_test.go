package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AP second pass (2026-12-29): script-data escaped
// states, glued/duplicate attributes, and the attribute
// character-reference exception.
func TestLaneAP20261229bScriptDoubleEscape(t *testing.T) {
	// <!-- inside a script enters the escaped state and
	// a nested <script> the double-escaped state, where
	// </script> only exits the double escape: the
	// button is script text, never markup.
	body := `<script><!--<script></script>` +
		`<button onclick="eval(x)">a</button>--></script>`
	if got := Analyze([]models.Exchange{
		page("https://app.example.test/home", body)}); len(got) != 0 {
		t.Errorf("double-escaped script content flagged: %+v", got)
	}
	// Positive controls: a handler after the real close
	// is live, and a plain escaped script still closes
	// at its </script>.
	for _, body := range []string{
		body + `<button onclick="eval(x)">a</button>`,
		`<script><!-- alert(1) </script><button onclick="eval(x)">a</button>`,
		`<script>var s = "<button>";</script><button onclick="eval(x)">a</button>`,
	} {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("live handler missed %q: %+v", body, got)
		}
	}
}

func TestLaneAP20261229bGluedDuplicateAndEntityAttrs(t *testing.T) {
	// Glued attribute after a quoted value is parsed.
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<button title="x"onclick="eval(x)">a</button>`)})
	if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
		t.Errorf("glued onclick missed: %+v", got)
	}
	// First duplicate wins in both orders.
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<button onclick="save()" onclick="eval(x)">a</button>`)})
	if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers {
		t.Errorf("duplicate onclick, benign first: %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<button onclick="eval(x)" onclick="save()">a</button>`)})
	if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
		t.Errorf("duplicate onclick, dangerous first: %+v", got)
	}
	// A legacy named reference without a semicolon
	// followed by an alphanumeric is literal in an
	// attribute value: &quotx is not a quote. Judged on
	// the decoded attribute value itself, since an
	// eval( shape counts dangerous however malformed
	// its argument is.
	if attrs := parseAttrs(` onclick="eval(&quotx&quot)"`); attrs["onclick"] != `eval(&quotx")` {
		t.Errorf("legacy entity without semicolon decoded: %q", attrs["onclick"])
	}
	// Controls: the semicolon spelling and numeric
	// references (semicolon or not) do decode.
	for _, body := range []string{
		`<button onclick="eval(&quot;x&quot;)">a</button>`,
		`<button onclick="&#101;val(x)">a</button>`,
		`<button onclick="&#x65val(x)">a</button>`,
	} {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler {
			t.Errorf("decoded handler missed %q: %+v", body, got)
		}
	}
}
