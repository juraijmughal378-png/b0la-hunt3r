package ratelimit

import "testing"

// Third pass, vocabulary: expensive AI surfaces named by their
// operation (embeddings, transcription, translation) were not
// sensitive tokens, so 20 served hits with no throttle evidence
// on them inventoried nothing.
func TestReview29cExpensiveAITokens(t *testing.T) {
	for _, path := range []string{
		"/api/embeddings", "/api/transcription",
		"/api/translate", "/api/summarize",
	} {
		out := Analyze(served(20, "POST",
			"https://api.example.test"+path, captured()))
		if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
			t.Errorf("%s: %+v, want loud no-evidence", path, out)
		}
	}
	// Controls: ordinary routes stay quiet, known token unchanged.
	if out := Analyze(served(20, "POST",
		"https://api.example.test/notes", captured())); len(out) != 0 {
		t.Errorf("notes invented: %+v", out)
	}
	out := Analyze(served(20, "POST",
		"https://api.example.test/search", captured()))
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Errorf("search control: %+v", out)
	}
}
