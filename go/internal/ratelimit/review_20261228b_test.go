package ratelimit

import "testing"

// 2026-12-28 wave AN: HTML-entity spellings and the
// throttled/quota refusal wordings are throttle
// evidence exactly like the plain phrase; missing them
// fabricates a loud no-evidence verdict.
func TestReview20261228bRefusalEvidenceSpellings(t *testing.T) {
	url := "https://api.example.test/v1/invite"
	for _, body := range []string{
		`<p>Too&#32;many requests</p>`,
		`<p>too&nbsp;many requests</p>`,
		`{"error":"request throttled"}`,
		`{"error":"quota exceeded"}`,
	} {
		xs := append(served(20, "POST", url, captured()),
			ex("alice", "POST", url, 403, body, captured()))
		if out := Analyze(xs); len(out) != 0 {
			t.Fatalf("body %q must suppress loud: %+v", body, out)
		}
	}
	// Positive controls: plain phrase still evidence, an
	// unrelated refusal still loud.
	xs := append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 403, "too many requests", captured()))
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("plain phrase broke: %+v", out)
	}
	xs = append(served(20, "POST", url, captured()),
		ex("alice", "POST", url, 403, `{"error":"slow down"}`, captured()))
	if out := Analyze(xs); len(out) != 1 ||
		out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("unrelated body must stay loud: %+v", out)
	}
}
