package ratelimit

import "testing"

// 2026-12-29 second pass, vocabulary: "throttling",
// "too frequent" and "rate exceeded" are the same
// throttle evidence as "too many"/"throttled", but the
// body-phrase set missed them, so a throttled endpoint
// with 20 served hits still read as no-evidence loud.
func TestReview29bThrottleBodyPhrases(t *testing.T) {
	url := "https://api.example.test/otp/verify"
	for _, body := range []string{
		`{"error":"throttling in effect"}`,
		`{"error":"requests too frequent"}`,
		`{"error":"rate exceeded, retry later"}`,
	} {
		xs := served(20, "POST", url, captured())
		xs[0].ResponseBody = body
		for _, e := range Analyze(xs) {
			if e.Verdict == VerdictNoEvidenceManyHits {
				t.Errorf("body %s not throttle evidence: %+v", body, e)
			}
		}
	}
	// Positive controls: ordinary prose stays no evidence,
	// and the known phrase still suppresses.
	xs := served(20, "POST", url, captured())
	xs[0].ResponseBody = `{"note":"limit is generous, slow lane open"}`
	found := false
	for _, e := range Analyze(xs) {
		if e.Verdict == VerdictNoEvidenceManyHits && e.Loud {
			found = true
		}
	}
	if !found {
		t.Errorf("ordinary prose suppressed loud verdict: %+v", Analyze(xs))
	}
	xs[0].ResponseBody = `{"error":"too many requests"}`
	for _, e := range Analyze(xs) {
		if e.Verdict == VerdictNoEvidenceManyHits {
			t.Errorf("known phrase regressed: %+v", e)
		}
	}
}
