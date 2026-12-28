package paymentguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): JS whitespace between tokens
// includes NBSP, BOM and the Unicode space separators, not
// only ASCII \s; a constructor reached as a bracket member
// of the global object is the same construction.
func TestReview20261228UnicodeGapAndBracketCtor(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://shop.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictBasicCard {
				return true
			}
		}
		return false
	}
	args := "([{supportedMethods:'basic-card'}],{total:{label:'x'," +
		"amount:{currency:'USD',value:'1'}}})"
	if !has("<script>new PaymentRequest" + args + "</script>") {
		t.Fatal("positive control lost")
	}
	for _, gap := range []string{"\u00a0", "\ufeff", "\u2003", "\u3000"} {
		if !has("<script>new" + gap + "PaymentRequest" + args + "</script>") {
			t.Errorf("gap %q after new missed", gap)
		}
	}
	if !has("<script>new globalThis['PaymentRequest']" + args + "</script>") {
		t.Error("bracket-member constructor missed")
	}
	if has("<script>new other['PaymentRequest']" + args + "</script>") {
		t.Error("unrelated bracket constructor flagged")
	}
}
