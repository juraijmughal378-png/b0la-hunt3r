package windowopenguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: alias chains — a copy of a tracked
// open/window alias is the same binding (const o =
// window.open; const o2 = o; o2(url)), an abruptly-closed
// comment (<!-->) is complete so the script after it
// runs, and attribute text carrying a stray ">" must not
// spin parseAttrs forever. A copy made after the source
// was rebound, a rebound copy, and a real comment stay
// inert.
func TestReview20261229bAliasChainAndAbruptComment(t *testing.T) {
	loud := []string{
		`const o=window.open;const o2=o;o2("https://partner.example.net/x")`,
		`const o=window.open;const o2=o;const o3=o2;o3("https://partner.example.net/x")`,
		`const w=window;const w2=w;w2.open("https://partner.example.net/x")`,
		`const {open:o}=window;const o2=o;o2("https://partner.example.net/x")`,
		`window.open("https://partner.example.net/x")`,
	}
	for _, code := range loud {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener || !got[0].Loud {
			t.Errorf("alias chain %q: %+v, want loud cross-origin", code, got)
		}
	}
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<!--><script>window.open("https://partner.example.net/x")</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener || !got[0].Loud {
		t.Errorf("abrupt comment: %+v, want loud cross-origin", got)
	}
	inert := []string{
		`let o=window.open;o=fake;const o2=o;o2("https://partner.example.net/x")`,
		`const o=window.open;let o2=o;o2=fake;o2("https://partner.example.net/x")`,
		`const o=fake.open;const o2=o;o2("https://partner.example.net/x")`,
		`const o2=o;const o=window.open;o2("https://partner.example.net/x")`,
	}
	for _, code := range inert {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 0 {
			t.Errorf("inert chain flagged %q: %+v", code, got)
		}
	}
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<!-- <script>window.open("https://partner.example.net/x")</script> -->`)})
	if len(got) != 0 {
		t.Errorf("commented script flagged: %+v", got)
	}
}

func TestReview20261229bStrayAttrAngleTerminates(t *testing.T) {
	body := `<iframe srcdoc="<script>window.open(\"https://partner.example.net/x\")</script>"></iframe>` +
		`<script>window.open("https://partner.example.net/x")</script>`
	got := Analyze([]models.Exchange{page("https://app.example.test/dashboard", body)})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictCrossOriginNoNoopener && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("stray > in attribute text: got %+v want the live script inventoried loud", got)
	}
}
