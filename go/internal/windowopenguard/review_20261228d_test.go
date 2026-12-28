package windowopenguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: a features string held in a tracked
// constant — const f = "noopener"; window.open(url,
// "_blank", f) — severs the opener exactly like the
// literal, but read as loud cross-origin no-noopener. A
// rebound or non-noopener constant, and a dynamic
// features value, stay loud.
func TestReview20261228dConstFeaturesString(t *testing.T) {
	protected := []string{
		`const f="noopener"; window.open("https://partner.example.net/x","_blank",f)`,
		`const f="noreferrer"; window.open("https://partner.example.net/x","_blank",f)`,
		`const f="noop"+"ener"; window.open("https://partner.example.net/x","_blank",f)`,
		`let f="noopener"; window.open("https://partner.example.net/x","_blank",f)`,
		// Positive control: literal features still protected.
		`window.open("https://partner.example.net/x","_blank","noopener")`,
	}
	for _, code := range protected {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictProtected || got[0].Loud {
			t.Errorf("const features %q: %+v, want quiet protected", code, got)
		}
	}
	loud := []string{
		`let f="noopener"; f="popup"; window.open("https://partner.example.net/x","_blank",f)`,
		`const f="popup"; window.open("https://partner.example.net/x","_blank",f)`,
		`window.open("https://partner.example.net/x","_blank",features)`,
		`window.open("https://partner.example.net/x","_blank",f); const f="noopener";`,
		// Positive control: no features stays loud.
		`window.open("https://partner.example.net/x")`,
	}
	for _, code := range loud {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener || !got[0].Loud {
			t.Errorf("loud features %q: %+v, want loud cross-origin", code, got)
		}
	}
}
