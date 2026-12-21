package bizflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 34 (reviewer second pass): URL-spelling
// parity between flow detection and templating, price
// keys that supply no value, per-field evidence
// attribution, nested-route step-skip false positives,
// format-character labels and flow-name noun forms.

func TestWave34FlowTokenURLSpellings(t *testing.T) {
	for _, raw := range []string{
		`https://shop.example.test/api\checkout`,
		"https://shop.example.test/api\t/checkout",
		"https://shop.example.test/api\r\n/checkout",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", raw, 200, `{"price":1}`),
		})
		e := wave7Find(entries, VerdictClientPriced)
		if e == nil || e.Template != "/api/checkout" {
			t.Errorf("flow missed for URL spelling %q: %+v", raw, entries)
		}
	}
}

func TestWave34PriceKeyWithoutValueNotPriced(t *testing.T) {
	for _, body := range []string{
		`{"price":null}`, `{"price":true}`, `{"price":false}`,
		`{"price":""}`, `{"price":"  "}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		})
		if e := wave7Find(entries, VerdictClientPriced); e != nil {
			t.Errorf("valueless price key flagged: %s -> %+v", body, e)
		}
	}
	// A duplicate key with a real value still counts, and
	// a BOM after leading whitespace does not hide a body.
	for _, body := range []string{
		`{"price":null,"price":5}`,
		" \ufeff{\"price\":5}",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		})
		if wave7Find(entries, VerdictClientPriced) == nil {
			t.Errorf("priced body missed: %q -> %+v", body, entries)
		}
	}
}

func TestWave34FieldEvidenceAttribution(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{"price":1,"quantity":-1}`),
		ex("bob", "POST", "https://shop.example.test/api/checkout", 403, `{}`),
		ex("carol", "POST", "https://shop.example.test/api/checkout", 500, `{"price":2}`),
	})
	priced := wave7Find(entries, VerdictClientPriced)
	if priced == nil || priced.Hits != 2 ||
		strings.Join(priced.Identities, ",") != "alice,carol" ||
		len(priced.Statuses) != 2 || priced.Statuses[0] != 200 || priced.Statuses[1] != 500 {
		t.Fatalf("client-priced evidence misattributed: %+v", priced)
	}
	qty := wave7Find(entries, VerdictNegativeQty)
	if qty == nil || qty.Hits != 1 ||
		strings.Join(qty.Identities, ",") != "alice" ||
		len(qty.Statuses) != 1 || qty.Statuses[0] != 200 {
		t.Fatalf("negative-quantity evidence misattributed: %+v", qty)
	}
	// The inventory entry still covers the whole flow.
	inv := wave7Find(entries, VerdictSensitiveFlow)
	if inv == nil || inv.Hits != 3 || len(inv.Identities) != 3 {
		t.Fatalf("inventory entry shrank: %+v", inv)
	}
}

func TestWave34RepeatedStatusesFromRepeatersOnly(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < RepeatedThreshold; i++ {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200, `{}`))
	}
	exchanges = append(exchanges,
		ex("bob", "POST", "https://shop.example.test/api/coupon/redeem", 500, `{}`))
	e := wave7Find(Analyze(exchanges), VerdictRepeatedUse)
	if e == nil || len(e.Statuses) != 1 || e.Statuses[0] != 200 {
		t.Fatalf("repeated-use statuses include a non-repeater: %+v", e)
	}
}

func TestWave34NestedRouteIsNotStepSkip(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/cart", 200, ``),
		ex("bob", "POST", "https://shop.example.test/api/cart/checkout", 200, `{}`),
	})
	if e := wave7Find(entries, VerdictStepSkip); e != nil {
		t.Fatalf("nested /cart/checkout route flagged as skip: %+v", e)
	}
	// A genuinely skipped step still flags.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://shop.example.test/api/cart", 200, ``),
		ex("bob", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	if wave7Find(entries, VerdictStepSkip) == nil {
		t.Fatalf("real step skip missed: %+v", entries)
	}
}

func TestWave34FormatCharacterLabelsFolded(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice\u2066evil\u2069", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice\u2060evil\u061c", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	e := wave7Find(entries, VerdictSensitiveFlow)
	if e == nil || len(e.Identities) != 1 || e.Identities[0] != "aliceevil" {
		t.Fatalf("format characters not folded: %+v", e)
	}
	if strings.ContainsAny(e.Detail(), "\u2066\u2069\u2060\u061c") {
		t.Fatalf("Detail carries format characters: %q", e.Detail())
	}
}

func TestWave34FlowNameNounForms(t *testing.T) {
	for tok, want := range map[string]string{
		"registration": "registration", "registrations": "registration",
		"verification": "verification", "verifications": "verification",
		"subscription": "subscription", "subscriptions": "subscription",
		"voting": "voting",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/"+tok, 200, `{}`),
		})
		e := wave7Find(entries, VerdictSensitiveFlow)
		if e == nil || e.Flow != want {
			t.Errorf("token %s: want flow %s, got %+v", tok, want, entries)
		}
	}
}
