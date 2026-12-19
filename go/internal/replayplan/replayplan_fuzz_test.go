package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Invariant: no drafted check ever carries a mutation
// (or any non-query GraphQL document) in its read leg,
// whatever the recording contains.
func FuzzDraftNeverMutationReadLeg(f *testing.F) {
	f.Add(`{"query":"query { node { id } }"}`)
	f.Add(`{"query":"mutation { deleteDocument { id } }"}`)
	f.Add(`{"query":"query { a } mutation { b }"}`)
	f.Fuzz(func(t *testing.T, body string) {
		ex := []models.Exchange{
			{IdentityLabel: "alice", Method: "POST", URL: "http://127.0.0.1:4000/graphql", RequestBody: body},
			{IdentityLabel: "alice", Method: "POST", URL: "http://127.0.0.1:4000/graphql",
				RequestBody: `{"query":"mutation { deleteDocument { id } }"}`},
		}
		for _, c := range Draft(ex, "alice") {
			if strings.TrimSpace(c.ReadBody) != "" && !stateverify.IsGraphQLQueryBody(c.ReadBody) {
				t.Fatalf("drafted non-query read leg: %+v", c)
			}
		}
	})
}
