package bizflow

import (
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
