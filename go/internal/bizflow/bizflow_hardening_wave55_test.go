package bizflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave55Ex(id, method, url, body string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, URL: url,
		Status: status, RequestBody: body}
}

func wave55Find(entries []Entry, verdict string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	return nil
}

func TestWave55FlowTokenSpellings(t *testing.T) {
	for _, url := range []string{
		"https://shop.example.test/api/checkout;jsessionid=SECRETVALUE",
		"https://shop.example.test/api/checkout.json",
	} {
		entries := Analyze([]models.Exchange{
			wave55Ex("alice", "POST", url, `{"price":1}`, 200),
		})
		if wave55Find(entries, VerdictClientPriced) == nil {
			t.Fatalf("flow spelling %q missed: %+v", url, entries)
		}
		for _, e := range entries {
			if e.Template == "/api/checkout;jsessionid=SECRETVALUE" {
				t.Fatalf("matrix value recorded: %+v", e)
			}
		}
	}
	for _, url := range []string{
		"https://shop.example.test/api/verifyOtp",
		"https://shop.example.test/api/coupons/redeem",
	} {
		entries := Analyze([]models.Exchange{
			wave55Ex("alice", "POST", url, `{}`, 200),
		})
		if wave55Find(entries, VerdictSensitiveFlow) == nil {
			t.Fatalf("flow spelling %q missed: %+v", url, entries)
		}
	}
	// Substring lookalikes stay quiet.
	entries := Analyze([]models.Exchange{
		wave55Ex("alice", "POST", "https://shop.example.test/api/compromise", `{"price":1}`, 200),
	})
	if len(entries) != 0 {
		t.Fatalf("lookalike flow flagged: %+v", entries)
	}
}

func TestWave55DuplicateBodyKeys(t *testing.T) {
	for _, body := range []string{
		`{"quantity":-1,"quantity":5}`,
		`{"quantity":5,"quantity":-1}`,
		`{"quantity":0,"quantity":-2}`,
	} {
		entries := Analyze([]models.Exchange{
			wave55Ex("alice", "POST", "https://shop.example.test/api/checkout", body, 200),
		})
		e := wave55Find(entries, VerdictNegativeQty)
		if e == nil || e.Shape != "negative" {
			t.Fatalf("duplicate quantity hidden: %s -> %+v", body, entries)
		}
	}
}

func TestWave55IdentityPaddingRepeat(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < 6; i++ {
		id := "alice"
		if i%2 == 0 {
			id = " alice "
		}
		exchanges = append(exchanges, wave55Ex(id, "POST",
			"https://shop.example.test/api/coupon/redeem", `{}`, 200))
	}
	e := wave55Find(Analyze(exchanges), VerdictRepeatedUse)
	if e == nil || e.Hits != 6 || len(e.Identities) != 1 {
		t.Fatalf("padded identity split repeat: %+v", e)
	}
}

func TestWave55RetryShapePerIdentity(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < RepeatedThreshold; i++ {
		exchanges = append(exchanges, wave55Ex("alice", "POST",
			"https://shop.example.test/api/coupon/redeem", `{"code":"x"}`, 200))
	}
	exchanges = append(exchanges, wave55Ex("bob", "POST",
		"https://shop.example.test/api/coupon/redeem", `{"code":"y"}`, 200))
	e := wave55Find(Analyze(exchanges), VerdictRepeatedUse)
	if e == nil || e.RetryShape != "identical" {
		t.Fatalf("other identity varied the retry shape: %+v", e)
	}
}

func TestWave55StepSkipOrder(t *testing.T) {
	// Alice reaches checkout before cart in her trace;
	// bob shows the full chain. The later cart does not
	// un-skip her checkout.
	entries := Analyze([]models.Exchange{
		wave55Ex("bob", "GET", "https://shop.example.test/cart", "", 200),
		wave55Ex("bob", "POST", "https://shop.example.test/checkout", `{}`, 200),
		wave55Ex("alice", "POST", "https://shop.example.test/checkout", `{}`, 200),
		wave55Ex("alice", "GET", "https://shop.example.test/cart", "", 200),
	})
	e := wave55Find(entries, VerdictStepSkip)
	if e == nil || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("out-of-order step skip missed: %+v", entries)
	}
	// In-order trace: no skip.
	entries = Analyze([]models.Exchange{
		wave55Ex("bob", "GET", "https://shop.example.test/cart", "", 200),
		wave55Ex("alice", "GET", "https://shop.example.test/cart", "", 200),
		wave55Ex("alice", "POST", "https://shop.example.test/checkout", `{}`, 200),
	})
	if wave55Find(entries, VerdictStepSkip) != nil {
		t.Fatalf("in-order trace flagged skip: %+v", entries)
	}
}
