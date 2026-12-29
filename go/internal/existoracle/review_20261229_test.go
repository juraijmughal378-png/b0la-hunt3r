package existoracle

// Adversarial review 2026-12-29 (lane Q3): dynamic
// per-request values that differ (request_id numbers,
// short trace strings, the requested object id echoed
// in the error message) fabricated a body_split — the
// same error variant judged distinguishable, with
// evidence rows that could not even show the claimed
// difference. Failing-first, with positive controls
// that genuine variant words/codes still split.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261229DynamicValuesNoBodySplit(t *testing.T) {
	ex := func(url string, status int, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: url, Status: status, ResponseBody: body}
	}
	cases := []struct {
		name string
		a, b models.Exchange
		leak string
	}{
		{"numeric request_id",
			ex("https://api.test/orders/1", 404, `{"error":"not found","request_id":11111}`),
			ex("https://api.test/orders/2", 404, `{"error":"not found","request_id":22222}`),
			"11111"},
		{"short trace string",
			ex("https://api.test/orders/1", 404, `{"error":"not found","trace":"a1b2c3"}`),
			ex("https://api.test/orders/2", 404, `{"error":"not found","trace":"d4e5f6"}`),
			"a1b2c3"},
		{"echoed object id in message",
			ex("https://api.test/orders/111", 404, `{"error":"order 111 not found"}`),
			ex("https://api.test/orders/222", 404, `{"error":"order 222 not found"}`),
			""},
		{"bare correlation id",
			ex("https://api.test/orders/1", 403, "denied correlation_id=abc12345"),
			ex("https://api.test/orders/2", 403, "denied correlation_id=xyz98765"),
			"abc12345"},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{tc.a, tc.b})
		if len(got) != 1 {
			t.Fatalf("%s: analyses = %+v", tc.name, got)
		}
		if got[0].BodySplit || got[0].Verdict != VerdictNoSplit {
			t.Errorf("%s: verdict=%s bodySplit=%v bodies=%q, want no split for dynamic-only difference",
				tc.name, got[0].Verdict, got[0].BodySplit, got[0].Bodies403)
		}
		if tc.leak != "" {
			blob := strings.Join(append(got[0].Bodies403, got[0].Bodies404...), "|")
			if strings.Contains(blob, tc.leak) {
				t.Errorf("%s: evidence %q leaks dynamic value %q", tc.name, blob, tc.leak)
			}
		}
	}
	// Positive controls: genuine variant words and
	// ALL_CAPS error codes still split, and the status
	// split is untouched.
	got := Analyze([]models.Exchange{
		ex("https://api.test/orders/1", 403, `{"error":"ERR_403_OWNER_ONLY"}`),
		ex("https://api.test/orders/2", 403, `{"error":"ERR_403_STRANGER"}`),
	})
	if len(got) != 1 || !got[0].BodySplit {
		t.Errorf("error-code variant control broke: %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("https://api.test/orders/111", 403, "forbidden for owner"),
		ex("https://api.test/orders/222", 404, "no such order"),
	})
	if len(got) != 1 || !got[0].StatusSplit || got[0].Verdict != VerdictStatusSplit {
		t.Errorf("status split control broke: %+v", got)
	}
}
