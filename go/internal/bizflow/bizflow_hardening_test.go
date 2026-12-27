package bizflow

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Failing tests encode the
// documented contract and isolate real bugs (reported,
// not fixed here):
//
//  1. Chain steps "cart" and "confirm" are not flow
//     tokens, so they are never recorded: a checkout
//     skip proven by another identity's cart, and any
//     confirm step-skip, can never fire.
//  2. Sort has no method/identity tiebreak: entries
//     tying on rank+flow+template+field (GET vs POST,
//     two step-skip identities) order by map iteration.
//  3. Entries from one group share Identities/Statuses
//     backing arrays; mutating one corrupts siblings.
//  4. A body carrying both negative and zero for one
//     quantity field records whichever shape map
//     iteration visits last.

func hardeningFind(entries []Entry, verdict string) []Entry {
	out := []Entry{}
	for _, e := range entries {
		if e.Verdict == verdict {
			out = append(out, e)
		}
	}
	return out
}

func TestHardeningEmptyAndNonFlow(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %+v, want non-nil empty", got)
	}
	if got := Analyze([]models.Exchange{}); len(got) != 0 {
		t.Fatalf("empty = %+v", got)
	}
	// Flow words in query, fragment or host never count;
	// only path tokens do.
	for _, u := range []string{
		"https://shop.example.test/api/items?next=/checkout",
		"https://shop.example.test/api/items#/checkout",
		"https://checkout.example.test/api/items",
		"https://shop.example.test/api/checkoutnow",
		"https://shop.example.test/api/sign-up",
		"https://shop.example.test/api/check-out",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "POST", u, 200, `{}`)}); len(got) != 0 {
			t.Errorf("%s flagged: %+v", u, got)
		}
	}
	// Percent-encoded and upper-case path tokens match.
	for _, u := range []string{
		"https://shop.example.test/api/%63heckout",
		"https://shop.example.test/api/CHECKOUT",
		"https://shop.example.test/api/shop_checkout",
	} {
		got := Analyze([]models.Exchange{ex("alice", "POST", u, 200, `{}`)})
		if len(hardeningFind(got, VerdictSensitiveFlow)) != 1 {
			t.Errorf("%s not inventoried: %+v", u, got)
		}
	}
}

func TestHardeningFlowVocabularyAndClasses(t *testing.T) {
	cases := map[string][2]string{
		"checkout": {"checkout", "money"}, "purchase": {"purchase", "money"},
		"buy": {"purchase", "money"}, "pay": {"payment", "money"},
		"billing": {"payment", "money"}, "refund": {"refund", "money"},
		"voucher": {"coupon", "money"}, "promo": {"coupon", "money"},
		"redeem": {"coupon", "money"}, "reward": {"coupon", "money"},
		"loyalty": {"coupon", "money"}, "transfer": {"transfer", "money"},
		"payout": {"transfer", "money"}, "withdraw": {"transfer", "money"},
		"reset": {"password-reset", "identity"}, "forgot": {"password-reset", "identity"},
		"register": {"registration", "identity"}, "signup": {"registration", "identity"},
		"invite": {"registration", "identity"}, "verify": {"verification", "identity"},
		"otp": {"verification", "identity"}, "booking": {"booking", "automation"},
		"reserve": {"booking", "automation"}, "reservation": {"booking", "automation"},
		"appointment": {"booking", "automation"}, "vote": {"voting", "automation"},
		"review": {"review", "automation"}, "export": {"export", "automation"},
		"subscribe": {"subscription", "automation"},
	}
	for tok, want := range cases {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/"+tok, 200, `{}`),
		})
		found := false
		for _, e := range got {
			if e.Verdict == VerdictSensitiveFlow && e.Flow == want[0] && e.Class == want[1] {
				found = true
			}
		}
		if !found {
			t.Errorf("token %s: want flow %s/%s in %+v", tok, want[0], want[1], got)
		}
	}
	// Two tokens of one flow in one exchange count once;
	// two flows each get the hit.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`),
	})
	for _, e := range hardeningFind(got, VerdictSensitiveFlow) {
		if e.Hits != 1 {
			t.Fatalf("same-flow tokens double-counted: %+v", e)
		}
	}
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout/coupon", 200, `{}`),
	})
	if len(hardeningFind(got, VerdictSensitiveFlow)) != 2 {
		t.Fatalf("two flows not both inventoried: %+v", got)
	}
}

func TestHardeningTemplateHygiene(t *testing.T) {
	secret := "canary" + "secretvalue123"
	got := Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://user:"+secret+"@shop.example.test/api/checkout/wallet-abcdef-123?token="+secret+"#"+secret,
			200, `{"total": 1, "note": "`+secret+`"}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout/a1b2c3d4e5", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout/-123456", 200, `{}`),
	})
	for _, e := range got {
		if strings.Contains(fmt.Sprintf("%+v", e), secret) || strings.Contains(e.Detail(), secret) {
			t.Fatalf("secret leaked: %+v", e)
		}
		if strings.Contains(e.Template, "wallet-abcdef-123") ||
			strings.Contains(e.Template, "a1b2c3d4e5") ||
			strings.Contains(e.Template, "-123456") {
			t.Fatalf("ID value in template: %+v", e)
		}
	}
	// Concrete IDs aggregate onto one template.
	sens := hardeningFind(got, VerdictSensitiveFlow)
	if len(sens) != 1 || sens[0].Hits != 3 || sens[0].Template != "/api/checkout/{id}" {
		t.Fatalf("aggregation wrong: %+v", sens)
	}
}

func TestHardeningPriceAndQuantityShapes(t *testing.T) {
	// Every price key, case-insensitive, nested in arrays.
	for _, key := range []string{"price", "TOTAL", "Amount", "subtotal", "discount", "currency", "cost", "fee"} {
		got := Analyze([]models.Exchange{
			ex("alice", "PUT", "https://shop.example.test/api/checkout", 200,
				`{"lines": [{"`+key+`": 1}]}`),
		})
		if len(hardeningFind(got, VerdictClientPriced)) != 1 {
			t.Errorf("price key %s missed: %+v", key, got)
		}
	}
	// Lookalike keys stay quiet; read-only methods stay
	// quiet; every mutating method flags.
	for _, body := range []string{`{"totalPrice": 1}`, `{"prices": 1}`, `{"unit_price": 1}`} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		})
		if len(hardeningFind(got, VerdictClientPriced)) != 0 {
			t.Errorf("lookalike %s flagged: %+v", body, got)
		}
	}
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		got := Analyze([]models.Exchange{
			ex("alice", method, "https://shop.example.test/api/checkout", 200, `{"total": 1}`),
		})
		if len(hardeningFind(got, VerdictClientPriced)) != 0 {
			t.Errorf("%s flagged priced: %+v", method, got)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "post", " Post "} {
		got := Analyze([]models.Exchange{
			ex("alice", method, "https://shop.example.test/api/checkout", 200, `{"total": 1}`),
		})
		if len(hardeningFind(got, VerdictClientPriced)) != 1 {
			t.Errorf("%q not flagged priced: %+v", method, got)
		}
	}
	// Quantity shapes: negative, zero (incl. -0), string
	// and positive stay quiet.
	cases := []struct {
		body  string
		shape string
	}{
		{`{"quantity": -1}`, "negative"},
		{`{"qty": -0.5}`, "negative"},
		{`{"units": 0}`, "zero"},
		{`{"count": -0}`, "zero"},
		{`{"quantity": "-5"}`, ""},
		{`{"quantity": 0.0001}`, ""},
		{`{"quantity": true}`, ""},
		{`{"quantity": null}`, ""},
	}
	for _, tc := range cases {
		got := hardeningFind(Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, tc.body),
		}), VerdictNegativeQty)
		if tc.shape == "" && len(got) != 0 {
			t.Errorf("%s flagged: %+v", tc.body, got)
		}
		if tc.shape != "" && (len(got) != 1 || got[0].Shape != tc.shape) {
			t.Errorf("%s = %+v, want shape %s", tc.body, got, tc.shape)
		}
	}
	// Malformed / trailing-data bodies never flag.
	for _, body := range []string{`{"total":`, `{"total":1} {"quantity":-1}`, ``, `null`, `[1,2]`} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		})
		if len(hardeningFind(got, VerdictClientPriced)) != 0 ||
			len(hardeningFind(got, VerdictNegativeQty)) != 0 {
			t.Errorf("body %q flagged: %+v", body, got)
		}
	}
}

func TestHardeningThresholdBoundaries(t *testing.T) {
	// Repeated: 4 quiet, 5 flags, refused hits still
	// count as hits (the shape is repetition).
	for n, want := range map[int]bool{4: false, 5: true, 6: true} {
		exchanges := []models.Exchange{}
		for i := 0; i < n; i++ {
			exchanges = append(exchanges,
				ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 403, `{}`))
		}
		got := hardeningFind(Analyze(exchanges), VerdictRepeatedUse)
		if (len(got) == 1) != want {
			t.Errorf("n=%d repeated=%+v want flag=%v", n, got, want)
		}
		if want && got[0].Hits != n {
			t.Errorf("n=%d hits=%d", n, got[0].Hits)
		}
	}
	// Distributed: 5 identities with one at 4 repeats
	// still distributed; one at 5 becomes repeated only.
	exchanges := []models.Exchange{}
	for i := 0; i < 4; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	for _, id := range []string{"bob", "carol", "dave", "erin"} {
		exchanges = append(exchanges,
			ex(id, "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	got := Analyze(exchanges)
	if len(hardeningFind(got, VerdictDistributedUse)) != 1 ||
		len(hardeningFind(got, VerdictRepeatedUse)) != 0 {
		t.Fatalf("4+1x4 shape wrong: %+v", got)
	}
	// Review 2026-12-27: empty label is unlabelled,
	// not one identity.
	exchanges = []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			ex("", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	if len(hardeningFind(Analyze(exchanges), VerdictRepeatedUse)) != 0 {
		t.Fatalf("empty identity repeats fabricated")
	}
}

func TestHardeningStepSkipEdges(t *testing.T) {
	// Earlier step refused still shows in the trace:
	// no skip. Later step refused: not served, no skip.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/forgot", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/forgot", 403, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/reset", 200, `{}`),
		ex("carol", "POST", "https://shop.example.test/api/reset", 403, `{}`),
	})
	if len(hardeningFind(got, VerdictStepSkip)) != 0 {
		t.Fatalf("trace/refused edges flagged: %+v", got)
	}
	// Status boundaries for served: 199/300 no, 200/299 yes.
	for status, want := range map[int]bool{199: false, 200: true, 299: true, 300: false} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/forgot", 200, `{}`),
			ex("bob", "POST", "https://shop.example.test/api/reset", status, `{}`),
		})
		if (len(hardeningFind(got, VerdictStepSkip)) == 1) != want {
			t.Errorf("status %d skip=%+v want %v", status, got, want)
		}
	}
	// Full-chain walker never skips; hits/statuses exact.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/payment", 201, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/payment", 200, `{}`),
	})
	skips := hardeningFind(got, VerdictStepSkip)
	if len(skips) != 1 || skips[0].Hits != 2 ||
		!reflect.DeepEqual(skips[0].Statuses, []int{200, 201}) {
		t.Fatalf("skip counts wrong: %+v", skips)
	}
}

// BUG 1: cart/confirm chain steps never recorded.
func TestHardeningChainCartAndConfirmSteps(t *testing.T) {
	// Alice shows cart; bob jumps to checkout.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/cart", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	skips := hardeningFind(got, VerdictStepSkip)
	if len(skips) != 1 || skips[0].Step != "checkout" {
		t.Fatalf("checkout skip proven by cart not flagged: %+v", got)
	}
	// Alice walks to payment; bob jumps to confirm.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/cart", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/payment", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/confirm", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/confirm", 200, `{}`),
	})
	skips = hardeningFind(got, VerdictStepSkip)
	if len(skips) != 1 || skips[0].Step != "confirm" || skips[0].Identities[0] != "bob" {
		t.Fatalf("confirm skip not flagged: %+v", got)
	}
}

// BUG 2: sort tiebreak missing.
func TestHardeningDeterministicOrder(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "PUT", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "DELETE", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/forgot", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/reset", 200, `{}`),
		ex("carol", "POST", "https://shop.example.test/api/reset", 200, `{}`),
		ex("dave", "POST", "https://shop.example.test/api/reset", 200, `{}`),
	}
	first := Analyze(exchanges)
	for i := 0; i < 100; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d order differs:\n%+v\nvs\n%+v", i, got, first)
		}
	}
	// Input order must not matter either.
	reversed := []models.Exchange{}
	for i := len(exchanges) - 1; i >= 0; i-- {
		reversed = append(reversed, exchanges[i])
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input order differs:\n%+v\nvs\n%+v", got, first)
	}
}

// BUG 3: shared slice backing arrays between entries.
func TestHardeningEntriesDoNotShareSlices(t *testing.T) {
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"total": 1, "quantity": -1}`),
	})
	if len(got) < 2 {
		t.Fatalf("entries=%+v", got)
	}
	got[0].Identities[0] = "MUTATED"
	got[0].Statuses[0] = 999
	for _, e := range got[1:] {
		if e.Identities[0] == "MUTATED" || e.Statuses[0] == 999 {
			t.Fatalf("sibling entry corrupted via shared slices: %+v", got)
		}
	}
}

// BUG 4: quantity shape from one body is map-order
// dependent when both signs appear for one field.
func TestHardeningQuantityShapeDeterministic(t *testing.T) {
	body := `{"a": {"quantity": -1}, "b": {"quantity": 0}}`
	first := hardeningFind(Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
	}), VerdictNegativeQty)
	if len(first) != 1 {
		t.Fatalf("entries=%+v", first)
	}
	for i := 0; i < 100; i++ {
		got := hardeningFind(Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		}), VerdictNegativeQty)
		if got[0].Shape != first[0].Shape {
			t.Fatalf("shape flips across runs: %q vs %q", got[0].Shape, first[0].Shape)
		}
	}
	// Negative is the stronger shape and should win.
	if first[0].Shape != "negative" {
		t.Fatalf("shape=%q, want negative to win over zero", first[0].Shape)
	}
}

func TestHardeningImmutabilityAndVolume(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 2000; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	snapshot := append([]models.Exchange{}, exchanges...)
	got := Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatal("input mutated")
	}
	rep := hardeningFind(got, VerdictRepeatedUse)
	if len(rep) != 1 || rep[0].Hits != 2000 || rep[0].RetryShape != "identical" {
		t.Fatalf("volume wrong: %+v", rep)
	}
	// Detail sentences carry no body values.
	for _, e := range got {
		if e.Detail() == "" || !strings.Contains(e.Detail(), e.Verdict[:7]) && !strings.Contains(e.Detail(), "flow") {
			t.Fatalf("detail empty/odd: %+v", e)
		}
	}
}
