package paymentguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-AU review (2026-12-28), third pass: constructing via
// Reflect.construct, or via a template-literal bracket member
// of the global object, is the same PaymentRequest
// construction as the plain new form; a Reflect.construct of
// an unrelated constructor stays quiet.
func TestReview20261228cReflectAndTemplateCtor(t *testing.T) {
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
	args := "[{supportedMethods:'basic-card'}],{total:{label:'x'," +
		"amount:{currency:'USD',value:'1'}}}"
	if !has("<script>new PaymentRequest(" + args + ")</script>") {
		t.Fatal("positive control lost")
	}
	if !has("<script>Reflect.construct(PaymentRequest,[" + args + "])</script>") {
		t.Error("Reflect.construct form missed")
	}
	if !has("<script>Reflect.construct(window.PaymentRequest,[" + args + "])</script>") {
		t.Error("qualified Reflect.construct form missed")
	}
	if !has("<script>new window[`PaymentRequest`](" + args + ")</script>") {
		t.Error("template-literal bracket constructor missed")
	}
	if has("<script>Reflect.construct(OtherRequest,[" + args + "])</script>") {
		t.Error("unrelated Reflect.construct flagged")
	}
	if has("<script>new other[`PaymentRequest`](" + args + ")</script>") {
		t.Error("unrelated template bracket constructor flagged")
	}
}
