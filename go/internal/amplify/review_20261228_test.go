package amplify

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): GraphQL-over-HTTP commonly
// answers 200 with an errors-only body when nothing
// executed (validation failure). Counting those aliases
// as served executions fabricates the brute-force
// shape from a request the server rejected.
func TestReview20261228GraphQLErrorsOnlyNotServed(t *testing.T) {
	body := gqlBody(aliasQuery("verifyOtp", 3))
	e := ex("alice", "POST", "https://h.test/graphql", 200, body)
	e.ResponseBody = `{"errors":[{"message":"Cannot query field"}]}`
	entries := Analyze([]models.Exchange{e})
	for _, en := range entries {
		if en.Loud {
			t.Fatalf("errors-only 200 executed nothing, got %+v", entries)
		}
	}
	// Positive controls: data present (even beside
	// errors — partial execution) and no recorded
	// response body both still count as served.
	for _, resp := range []string{
		`{"data":{"a0":false},"errors":[{"message":"x"}]}`,
		``,
	} {
		e.ResponseBody = resp
		entries = Analyze([]models.Exchange{e})
		found := false
		for _, en := range entries {
			if en.Verdict == VerdictSensitiveAlias && en.Loud {
				found = true
			}
		}
		if !found {
			t.Fatalf("resp %q must still flag sensitive alias: %+v", resp, entries)
		}
	}
}
