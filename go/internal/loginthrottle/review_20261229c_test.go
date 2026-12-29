package loginthrottle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 third pass: framework-default failure
// phrasings (Laravel "These credentials do not match our
// records", DRF "Unable to log in with provided
// credentials", SimpleJWT "No active account found...")
// matched no failure phrase, so repeated failed logins
// counted as zero failures. A generic 400 is still not a
// failure and "invalid credentials" still counts.
func TestReview20261229cFrameworkFailurePhrases(t *testing.T) {
	for _, body := range []string{
		`{"message":"These credentials do not match our records."}`,
		`{"non_field_errors":["Unable to log in with provided credentials."]}`,
		`{"detail":"No active account found with the given credentials"}`,
		`{"error":"Please enter a correct username and password"}`,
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
