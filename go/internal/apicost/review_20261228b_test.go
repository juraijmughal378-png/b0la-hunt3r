package apicost

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave Z (2026-12-28): expensive GraphQL was judged
// served on any 2xx, including the GraphQL-over-HTTP
// validation shape — 200 with an errors-only body,
// where nothing executed. Wave K fixed this in amplify;
// apicost kept fabricating expensive_graphql_served
// from a rejected query (single and all-error batch).
func TestReview20261228bGraphQLErrorsOnlyNotServed(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("query { ")
	for i := 0; i < GraphQLAliasThreshold; i++ {
		fmt.Fprintf(&sb, "a%d: field ", i)
	}
	sb.WriteString("}")
	envelope := `{"query":"` + sb.String() + `"}`
	errOnly := `{"errors":[{"message":"Cannot query field"}]}`

	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200, envelope, errOnly),
	})
	if find(entries, VerdictExpensiveGraphQLServe) != nil {
		t.Fatalf("errors-only 200 executed nothing, got %+v", entries)
	}
	// A batch whose every operation errors-only likewise.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+envelope+","+envelope+"]",
			"["+errOnly+","+errOnly+"]"),
	})
	if find(entries, VerdictExpensiveGraphQLServe) != nil {
		t.Fatalf("all-errors batch executed nothing, got %+v", entries)
	}
	// Positive controls: data beside errors (partial
	// execution) and no recorded response body still
	// count as served; a 4xx errors body is still
	// refusal evidence, not silence.
	for _, resp := range []string{
		`{"data":{"a0":1},"errors":[{"message":"x"}]}`,
		``,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", "http://h.test/graphql", 200, envelope, resp),
		})
		if find(entries, VerdictExpensiveGraphQLServe) == nil {
			t.Fatalf("resp %q must still flag expensive GraphQL: %+v", resp, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 400, envelope, errOnly),
	})
	if find(entries, VerdictRefused) == nil {
		t.Fatalf("400 errors body must stay refused evidence: %+v", entries)
	}
}
