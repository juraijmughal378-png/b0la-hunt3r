package paymentguard

import "testing"

// 2026-12-29 second pass: alias chains, Reflect.get
// (nested, aliased, alias-keyed), named/indexed frames
// and window proxies, and computed members through a
// literal alias key reach the same API as the plain
// spelling. Reassigned or shadowed aliases, foreign
// frames members, and dynamic keys stay quiet.
func TestReview20261229bLive(t *testing.T) {
	if got := review20261229Verdicts("<script>new PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=PaymentRequest;const B=A;new B([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new (Reflect.get(window,'PaymentRequest'))([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("reflect missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const R=Reflect;const R2=R;new (R2.get(window,'PaymentRequest'))([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("reflect alias chain missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new frames.foo.PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("frames named missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new frames[0].PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("frames index missed: %v", got)
	}
	if got := review20261229Verdicts("<script>new opener.PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("opener missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='PaymentRequest';new window[k]([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 1 {
		t.Errorf("computed alias key missed: %v", got)
	}
	if got := review20261229Verdicts("<script>const k='canMakePayment';pr[k]()</script>"); got[VerdictCapabilityCheck] != 1 {
		t.Errorf("capability alias key missed: %v", got)
	}
}
func TestReview20261229bInert(t *testing.T) {
	if got := review20261229Verdicts("<script>const A=PaymentRequest;let B=A;B=Other;new B([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("reassigned alias control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new foo.frames.foo.PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("foreign frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const frames={foo:{PaymentRequest:class{}}};new frames.foo.PaymentRequest([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("shadowed frames control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get(window,'PaymentRequest'))([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("shadowed Reflect control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>new window[next]([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("dynamic key control flagged: %v", got)
	}
	if got := review20261229Verdicts("<script>const A=Other;const B=A;new B([{supportedMethods:'basic-card'}],d)</script>"); got[VerdictBasicCard] != 0 {
		t.Errorf("other alias control flagged: %v", got)
	}
}
