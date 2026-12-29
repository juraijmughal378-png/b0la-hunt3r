package loginthrottle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: the common 400 failure
// phrasings "incorrect email or password" / "invalid
// email or password" matched no failure phrase, so eight
// failed logins counted as zero failures and the
// no-throttle signal never fired. A generic 400 is
// still not a failure and "invalid credentials" still
// counts (positive controls).
func TestReview20261229bEmailPasswordFailurePhrases(t *testing.T) {
	for _, body := range []string{
		`{"error":"Incorrect email or password"}`,
		`{"error":"Invalid email or password"}`,
		`{"error":"Login failed"}`,
	} {
		exchanges := make([]models.Exchange, 0, FailureThreshold)
		for i := 0; i < FailureThreshold; i++ {
			exchanges = append(exchanges, exBody("alice", "POST",
				"https://api.example.test/login", 400, body))
		}
		got := hardeningOnly(t, Analyze(exchanges))
		if got.Verdict != VerdictNoThrottleObserved ||
			got.TotalFailures() != FailureThreshold {
			t.Errorf("body %s: verdict=%q failures=%d, want no-throttle/%d",
				body, got.Verdict, got.TotalFailures(), FailureThreshold)
		}
	}
	exchanges := make([]models.Exchange, 0, FailureThreshold)
	for i := 0; i < FailureThreshold; i++ {
		exchanges = append(exchanges, exBody("alice", "POST",
			"https://api.example.test/login", 400,
			`{"error":"invalid request"}`))
	}
	got := hardeningOnly(t, Analyze(exchanges))
	if got.TotalFailures() != 0 || got.Verdict == VerdictNoThrottleObserved {
		t.Fatalf("generic 400 counted as failure: %+v", got)
	}
	exchanges = exchanges[:0]
	for i := 0; i < FailureThreshold; i++ {
		exchanges = append(exchanges, exBody("alice", "POST",
			"https://api.example.test/login", 400,
			`{"error":"invalid credentials"}`))
	}
	got = hardeningOnly(t, Analyze(exchanges))
	if got.Verdict != VerdictNoThrottleObserved {
		t.Fatalf("invalid-credentials control lost: %+v", got)
	}
}
