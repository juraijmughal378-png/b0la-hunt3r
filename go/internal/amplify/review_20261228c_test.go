package amplify

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): a variable-driven
// @skip/@include was counted as unknown even when the
// envelope itself supplied the Boolean variable (or the
// document declared its default), fabricating the
// sensitive-alias shape from fields that never executed.
// The graphql sibling already resolves variables and
// Boolean defaults before judging directive-skipped roots.
func TestReview20261228cVariableSkipResolvedFromEnvelope(t *testing.T) {
	body := func(query string, vars map[string]any) string {
		b, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
		return string(b)
	}
	skipped := []string{
		body("mutation($s: Boolean!) { a: verifyOtp @skip(if: $s) b: verifyOtp @skip(if: $s) c: verifyOtp @skip(if: $s) }",
			map[string]any{"s": true}),
		body("mutation($s: Boolean!) { a: verifyOtp @include(if: $s) b: verifyOtp @include(if: $s) c: verifyOtp @include(if: $s) }",
			map[string]any{"s": false}),
		// Boolean default in the document, no variables sent.
		gqlBody("mutation($s: Boolean! = true) { a: verifyOtp @skip(if: $s) b: verifyOtp @skip(if: $s) c: verifyOtp @skip(if: $s) }"),
	}
	for _, b := range skipped {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, b),
		})
		for _, en := range entries {
			if en.Loud {
				t.Errorf("variable-skipped fields executed nothing: %s -> %+v", b, entries)
			}
		}
	}
	// Positive controls: the variable values that execute
	// the fields still flag, and an unsupplied variable
	// stays unknown and counted (pinned wave-9 rule).
	executing := []string{
		body("mutation($s: Boolean!) { a: verifyOtp @skip(if: $s) b: verifyOtp @skip(if: $s) c: verifyOtp @skip(if: $s) }",
			map[string]any{"s": false}),
		body("mutation($s: Boolean!) { a: verifyOtp @include(if: $s) b: verifyOtp @include(if: $s) c: verifyOtp @include(if: $s) }",
			map[string]any{"s": true}),
		gqlBody("mutation($s: Boolean!) { a: verifyOtp @skip(if: $s) b: verifyOtp @skip(if: $s) c: verifyOtp @skip(if: $s) }"),
		// Envelope value overrides the document default.
		body("mutation($s: Boolean! = true) { a: verifyOtp @skip(if: $s) b: verifyOtp @skip(if: $s) c: verifyOtp @skip(if: $s) }",
			map[string]any{"s": false}),
	}
	for _, b := range executing {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, 200, b),
		})
		if en := find(entries, VerdictSensitiveAlias); en == nil || !en.Loud {
			t.Errorf("executing fields must still flag: %s -> %+v", b, entries)
		}
	}
}
