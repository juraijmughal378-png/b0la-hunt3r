package paymentguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 adversarial pass: a constructor reached by a
// bracket member spelled with literal concatenation, a
// supportedMethods key spelled as a computed literal (or
// literal concatenation), and a capability method reached
// by a concatenated bracket member are the same shapes as
// the plain spellings. A concatenated name that spells
// something else stays quiet.
func review20261229Verdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://shop.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261229ConcatSpellings(t *testing.T) {
	args := "[{supportedMethods:'basic-card'}],details"
	if got := review20261229Verdicts("<script>new PaymentRequest(" + args + ")</script>"); got[VerdictBasicCard] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"ctor bracket concat": `<script>new window['Payment'+'Request'](` + args + `)</script>`,
		"computed key":        `<script>new PaymentRequest([{['supportedMethods']:'basic-card'}],details)</script>`,
		"computed concat key": `<script>new PaymentRequest([{['supported'+'Methods']:'basic-card'}],details)</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictBasicCard] != 1 {
			t.Errorf("%s missed: %v", name, got)
		}
	}
	if got := review20261229Verdicts(`<script>pr['can'+'MakePayment']()</script>`); got[VerdictCapabilityCheck] != 1 {
		t.Errorf("capability bracket concat missed: %v", got)
	}
	if got := review20261229Verdicts(`<script>pr.canMakePayment()</script>`); got[VerdictCapabilityCheck] != 1 {
		t.Fatalf("capability positive control: %v", got)
	}
}

func TestReview20261229ConcatInert(t *testing.T) {
	for name, body := range map[string]string{
		"other ctor":       `<script>new window['Payment'+'Banana']([{supportedMethods:'basic-card'}],details)</script>`,
		"other key":        `<script>new PaymentRequest([{['supported'+'Banana']:'basic-card'}],details)</script>`,
		"other capability": `<script>pr['can'+'Banana']()</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictBasicCard] != 0 || got[VerdictCapabilityCheck] != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
