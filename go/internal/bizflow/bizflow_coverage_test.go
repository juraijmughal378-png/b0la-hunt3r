package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: the roll-up helper, unparseable URLs,
// non-JSON bodies, and nested body shapes.

func TestIsOneTime(t *testing.T) {
	if !IsOneTime("coupon") || !IsOneTime("refund") ||
		!IsOneTime("password-reset") || !IsOneTime("verification") {
		t.Fatal("one-time flows not recognised")
	}
	if IsOneTime("checkout") || IsOneTime("booking") || IsOneTime("export") {
		t.Fatal("non-one-time flow marked one-time")
	}
}

func TestUnparseableURLIsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "://bad-url", Status: 200,
			RequestBody: `{"total": 1}`},
	})
	if len(entries) != 0 {
		t.Fatalf("unparseable URL flagged: %+v", entries)
	}
}

func TestNonJSONBodyIsNotPriced(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`total=4999&currency=USD`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictClientPriced {
			t.Fatalf("form body flagged priced: %+v", entries)
		}
	}
}

func TestNestedBodyShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"order": {"lines": [{"quantity": 0}], "pricing": {"total": 5}}}`),
	})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	if !seen[VerdictNegativeQty] || !seen[VerdictClientPriced] {
		t.Fatalf("nested shapes missed: %+v", entries)
	}
	// A nested array of scalars is walked without panic.
	arrays := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"tags": ["a", "b"], "amounts": [1, 2]}`),
	})
	for _, e := range arrays {
		if e.Verdict == VerdictNegativeQty {
			t.Fatalf("scalar array flagged: %+v", arrays)
		}
	}
}

func TestRepeatedNonOneTimeFlowIsQuiet(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/booking/reserve", 200, `{}`))
	}
	entries := Analyze(exchanges)
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictRepeatedUse {
			found = true
			if IsOneTime(e.Flow) {
				t.Fatalf("booking treated as one-time: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("repeated booking not flagged: %+v", entries)
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were templateOf's unparseable-URL
// guard and ID fold, bodyKeys' empty body, walkBody's
// 4-level depth bound, Detail's step-skip sentence,
// and the repeat tie: two identities tied at the
// repeat threshold both count as repeaters.
func TestTemplateOfEdges(t *testing.T) {
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q", got)
	}
	if got := templateOf("https://shop.example.test/api/checkout/123/confirm"); got != "/api/checkout/{id}/confirm" {
		t.Fatalf("id fold = %q", got)
	}
	if got := templateOf("https://shop.example.test/api/cart"); got != "/api/cart" {
		t.Fatalf("plain = %q", got)
	}
}

func TestBodyKeysEdges(t *testing.T) {
	if prices, _, ok := bodyKeys(""); ok || len(prices) != 0 {
		t.Fatalf("empty body = (%v, %v)", prices, ok)
	}
	// A price key nested 6 levels deep is past the
	// 4-level walk bound: never collected.
	deep := `{"a":{"b":{"c":{"d":{"e":{"f":{"price":9}}}}}}}`
	if prices, _, ok := bodyKeys(deep); !ok || len(prices) != 0 {
		t.Fatalf("deep price = (%v, %v)", prices, ok)
	}
	// The same key shallow is collected.
	if prices, _, ok := bodyKeys(`{"price": 9}`); !ok || len(prices) != 1 || prices[0] != "price" {
		t.Fatalf("shallow price = (%v, %v)", prices, ok)
	}
}

func TestDetailStepSkip(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/cart", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "POST", "https://shop.example.test/api/payment", 200, `{}`),
		ex("bob", "POST", "https://shop.example.test/api/payment", 200, `{}`),
	})
	for _, e := range entries {
		if e.Verdict == VerdictStepSkip {
			d := e.Detail()
			if !strings.Contains(d, "payment") || !strings.Contains(d, "skippable") {
				t.Fatalf("detail wrong: %s", d)
			}
			return
		}
	}
	t.Fatalf("step skip not flagged: %+v", entries)
}

func TestRepeatTieBothIdentities(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{"code": "WELCOME10"}`),
			ex("bob", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{"code": "WELCOME10"}`))
	}
	found := false
	for _, e := range Analyze(exchanges) {
		if e.Verdict == VerdictRepeatedUse {
			found = true
			if len(e.Identities) != 2 {
				t.Fatalf("repeat identities = %v, want both", e.Identities)
			}
		}
	}
	if !found {
		t.Fatalf("tied repeat not flagged")
	}
}
