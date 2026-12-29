package ratelimit

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: method tunnelling (_method query parameter
// or X-HTTP-Method-Override header) is the same operation
// as the tunnelled verb; splitting tunnelled hits from
// plain ones keeps each group under the served threshold.
func TestReview29MethodTunnellingGroups(t *testing.T) {
	url := "https://api.example.test/otp/verify"
	xs := served(10, "POST", url, captured())
	xs = append(xs, served(10, "GET", url+"?_method=POST", captured())...)
	out := Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits ||
		out[0].Method != "POST" || out[0].Hits != 20 || !out[0].Loud {
		t.Fatalf("query-tunnelled hits split below threshold: %+v", out)
	}

	xs = served(10, "POST", url, captured())
	for i := 0; i < 10; i++ {
		e := ex("alice", "GET", url, 200, `{"ok":true}`, captured())
		e.RequestHeaders = []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Present: true, Value: "POST"},
		}
		xs = append(xs, e)
	}
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits ||
		out[0].Method != "POST" || out[0].Hits != 20 {
		t.Fatalf("header-tunnelled hits split below threshold: %+v", out)
	}

	// Positive controls: plain GET and POST stay separate
	// groups, and a safe/junk override changes nothing.
	xs = append(served(10, "GET", url, captured()),
		served(10, "POST", url, captured())...)
	if out = Analyze(xs); len(out) != 0 {
		t.Fatalf("plain methods merged: %+v", out)
	}
	xs = append(served(10, "POST", url+"?_method=GET", captured()),
		served(10, "GET", url, captured())...)
	if out = Analyze(xs); len(out) != 0 {
		t.Fatalf("safe override rewrote the recorded verb: %+v", out)
	}
}
