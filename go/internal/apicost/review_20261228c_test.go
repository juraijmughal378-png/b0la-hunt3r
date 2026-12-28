package apicost

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): wave Z stopped an
// all-errors GraphQL batch counting as served, and
// amplify drops errors-only operations from a partial
// batch, but apicost still pooled every operation: an
// expensive operation rejected in its batch slot beside
// a cheap executed one fabricated expensive_graphql_served.
func TestReview20261228cPartialBatchRejectedOpNotServed(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("query { ")
	for i := 0; i < GraphQLAliasThreshold; i++ {
		fmt.Fprintf(&sb, "a%d: field ", i)
	}
	sb.WriteString("}")
	expensive := `{"query":"` + sb.String() + `"}`
	cheap := `{"query":"query { me }"}`
	data := `{"data":{"me":1}}`
	errOnly := `{"errors":[{"message":"Cannot query field"}]}`

	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+expensive+","+cheap+"]",
			"["+errOnly+","+data+"]"),
	})
	if find(entries, VerdictExpensiveGraphQLServe) != nil {
		t.Fatalf("rejected expensive op executed nothing, got %+v", entries)
	}
	// Positive controls: the expensive operation in the
	// executed slot still flags, and a partial-data slot
	// (data beside errors) still counts as executed.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+cheap+","+expensive+"]",
			"["+errOnly+","+data+"]"),
	})
	if find(entries, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("executed expensive op must still flag: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+expensive+","+cheap+"]",
			`[{"data":{"a0":1},"errors":[{"message":"x"}]},`+data+"]"),
	})
	if find(entries, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("partial-data expensive op must still flag: %+v", entries)
	}
	// Lookalike control: response slots that do not line
	// up with the request batch are judged as recorded.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200,
			"["+expensive+","+cheap+"]",
			"["+errOnly+","+data+","+data+"]"),
	})
	if find(entries, VerdictExpensiveGraphQLServe) == nil {
		t.Fatalf("misaligned response must judge as recorded: %+v", entries)
	}
}
