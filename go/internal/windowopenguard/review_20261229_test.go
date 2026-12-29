package windowopenguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: indirect spellings that reach the
// same platform window.open — a sequence-expression
// callee, Reflect.get/Reflect.apply, and an
// array-destructured alias — inventoried nothing, so a
// cross-origin open without noopener hid behind them.
// A shadowed Reflect, a Reflect.get of another property
// and an array-destructuring reassignment stay inert.
func TestReview20261229IndirectOpenShapes(t *testing.T) {
	loud := []string{
		`(0,window.open)("https://partner.example.net/x")`,
		`Reflect.get(window,'open')("https://partner.example.net/x")`,
		`Reflect.get(window,'op'+'en')("https://partner.example.net/x")`,
		`Reflect.apply(window.open,window,["https://partner.example.net/x"])`,
		`const [o]=[window.open]; o("https://partner.example.net/x")`,
		// Positive control: the direct call stays loud.
		`window.open("https://partner.example.net/x")`,
	}
	for _, code := range loud {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener || !got[0].Loud {
			t.Errorf("indirect open %q: %+v, want loud cross-origin", code, got)
		}
	}
	// The indirect shapes still classify their arguments:
	// noopener through Reflect.apply reads protected.
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<script>Reflect.apply(window.open,window,["https://partner.example.net/x","_blank","noopener"])</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictProtected || got[0].Loud {
		t.Errorf("protected Reflect.apply: %+v, want quiet protected", got)
	}
	inert := []string{
		`const Reflect={get:(o,k)=>()=>{}}; Reflect.get(window,'open')("https://partner.example.net/x")`,
		`Reflect.get(window,'banana')("https://partner.example.net/x")`,
		`let o=window.open; [o]=[()=>{}]; o("https://partner.example.net/x")`,
		`const [o]=[foo.open]; o("https://partner.example.net/x")`,
		`foo.Reflect.get(window,'open')("https://partner.example.net/x")`,
	}
	for _, code := range inert {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 0 {
			t.Errorf("inert shape flagged %q: %+v", code, got)
		}
	}
}
