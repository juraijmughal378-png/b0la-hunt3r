package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 lane AA (2026-12-25): failures split across verb
// spellings (fullwidth POST) or verbs (POST+PUT) on one
// login endpoint must still reach the no-throttle
// threshold, and a secret-shaped recorded method must
// not be stored verbatim in the entry.
func TestLaneAA20261225VerbSplitAndSecretMethod(t *testing.T) {
	var exchanges []models.Exchange
	add := func(method string, n, status int) {
		for i := 0; i < n; i++ {
			exchanges = append(exchanges, models.Exchange{
				Method: method, URL: "https://app.example/login",
				Status: status, IdentityLabel: "alice",
			})
		}
	}
	add("POST", 4, 401)
	add("ＰＯＳＴ", 4, 401) // fullwidth spelling of POST
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Method != "POST" ||
		entries[0].Verdict != VerdictNoThrottleObserved ||
		entries[0].TotalFailures() != 8 {
		t.Fatalf("fullwidth verb split: %+v", entries)
	}

	exchanges = nil
	add("POST", 4, 401)
	add("PUT", 4, 401)
	entries = Analyze(exchanges)
	if len(entries) != 2 {
		t.Fatalf("cross-verb entries = %+v, want 2", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictNoThrottleObserved || e.EndpointFailures != 8 {
			t.Errorf("cross-verb split evaded threshold: %+v", e)
		}
		if !strings.Contains(e.Detail(), "8 across all verbs") {
			t.Errorf("detail hides cross-verb total: %s", e.Detail())
		}
	}

	// A throttled response under either verb suppresses
	// the cross-verb loud verdict.
	exchanges = nil
	add("POST", 4, 401)
	add("PUT", 4, 401)
	add("PUT", 1, 429)
	for _, e := range Analyze(exchanges) {
		if e.Method == "POST" && e.Verdict == VerdictNoThrottleObserved {
			t.Errorf("cross-verb loud despite observed throttle: %+v", e)
		}
	}

	secret := Analyze([]models.Exchange{{
		Method: "SKLIVESECRETVALUE", URL: "https://app.example/login",
		Status: 401, IdentityLabel: "alice",
	}})
	if len(secret) != 1 || secret[0].Method != "{redacted}" {
		t.Fatalf("secret-shaped method stored verbatim: %+v", secret)
	}
}
