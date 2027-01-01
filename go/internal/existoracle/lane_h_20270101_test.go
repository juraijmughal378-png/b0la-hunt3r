package existoracle

// Lane H 2027-01-01: grouping keyed on the recorded
// verb only, so a plain GET 404 and a GET carrying a
// _method=DELETE tunnel 403 grouped as one template
// and reported status_split — an existence signal
// manufactured by comparing two different effective
// operations. The effective (tunneled) verb is part
// of the operation being compared.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneHTunnelVerbDoesNotGroupWithPlainVerb(t *testing.T) {
	out := Analyze([]models.Exchange{
		{Method: "GET", URL: "https://x.test/orders/111", Status: 404,
			ResponseBody: `{"error":"not found"}`, IdentityLabel: "bob"},
		{Method: "GET", URL: "https://x.test/orders/222?_method=DELETE", Status: 403,
			ResponseBody: `{"error":"forbidden"}`, IdentityLabel: "bob"},
	})
	for _, a := range out {
		if a.Verdict == VerdictStatusSplit {
			t.Errorf("plain GET vs tunneled DELETE grouped into status_split: %+v", a)
		}
	}
	if len(out) != 2 {
		t.Fatalf("want 2 groups (plain + tunneled), got %d: %+v", len(out), out)
	}
}

func TestLaneHOverrideHeaderDoesNotGroupWithPlainVerb(t *testing.T) {
	out := Analyze([]models.Exchange{
		{Method: "POST", URL: "https://x.test/orders/111", Status: 404,
			ResponseBody: `{"error":"not found"}`, IdentityLabel: "bob"},
		{Method: "POST", URL: "https://x.test/orders/222", Status: 403,
			ResponseBody: `{"error":"forbidden"}`, IdentityLabel: "bob",
			RequestHeaders: []models.HeaderRecord{
				{Name: "X-HTTP-Method-Override", Value: "DELETE", Present: true}}},
	})
	for _, a := range out {
		if a.Verdict == VerdictStatusSplit {
			t.Errorf("plain POST vs override DELETE grouped into status_split: %+v", a)
		}
	}
	if len(out) != 2 {
		t.Fatalf("want 2 groups, got %d: %+v", len(out), out)
	}
}

func TestLaneHSameTunnelStillGroupsAndSplits(t *testing.T) {
	// Positive control: two tunneled DELETEs that split
	// 403/404 are still one operation and still split.
	out := Analyze([]models.Exchange{
		{Method: "GET", URL: "https://x.test/orders/111?_method=DELETE", Status: 404,
			ResponseBody: `{"error":"not found"}`, IdentityLabel: "bob"},
		{Method: "GET", URL: "https://x.test/orders/222?_method=delete", Status: 403,
			ResponseBody: `{"error":"forbidden"}`, IdentityLabel: "bob"},
	})
	if len(out) != 1 || out[0].Verdict != VerdictStatusSplit {
		t.Fatalf("same tunnel: %+v, want one status_split group", out)
	}
	// Plain same-verb split unchanged.
	out = Analyze([]models.Exchange{
		{Method: "GET", URL: "https://x.test/orders/111", Status: 404,
			ResponseBody: `{"error":"not found"}`, IdentityLabel: "bob"},
		{Method: "GET", URL: "https://x.test/orders/222", Status: 403,
			ResponseBody: `{"error":"forbidden"}`, IdentityLabel: "bob"},
	})
	if len(out) != 1 || out[0].Verdict != VerdictStatusSplit {
		t.Fatalf("plain split: %+v, want one status_split group", out)
	}
}

func TestLaneHJSONTunnelDoesNotGroupWithPlainVerb(t *testing.T) {
	out := Analyze([]models.Exchange{
		{Method: "POST", URL: "https://x.test/orders/111", Status: 404,
			ResponseBody: `{"error":"not found"}`, IdentityLabel: "bob",
			RequestBody: `{"note":"hi"}`},
		{Method: "POST", URL: "https://x.test/orders/222", Status: 403,
			ResponseBody: `{"error":"forbidden"}`, IdentityLabel: "bob",
			RequestBody: `{"_method":"DELETE"}`},
	})
	if len(out) != 2 {
		t.Fatalf("want 2 groups, got %d: %+v", len(out), out)
	}
}
