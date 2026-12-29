package injectmark

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: aggregation-stage
// operators ($merge/$out write a collection, $lookup
// joins one, $function runs server-side JS) were not in
// the operator vocabulary, so a served pipeline body
// carrying them was not operator-accepted. $ne still
// flags and an ordinary body stays quiet (controls).
func TestReview20261229bAggregationOperators(t *testing.T) {
	for _, body := range []string{
		`{"pipeline":[{"$merge":{"into":"users"}}]}`,
		`{"pipeline":[{"$out":"dump"}]}`,
		`{"pipeline":[{"$lookup":{"from":"users"}}]}`,
		`{"filter":{"$function":{"body":"function(){}"}}}`,
	} {
		entries := Analyze([]models.Exchange{
			h19Ex(200, "https://api.example.test/api/search", body, `{"ok":true}`),
		})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictOperatorAccepted && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("body %s: operator verdict missing: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		h19Ex(200, "https://api.example.test/api/search",
			`{"user":{"$ne":null}}`, `{"ok":true}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOperatorAccepted {
		t.Fatalf("$ne control broke: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		h19Ex(200, "https://api.example.test/api/search",
			`{"user":"alice"}`, `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("ordinary body flagged: %+v", entries)
	}
}
