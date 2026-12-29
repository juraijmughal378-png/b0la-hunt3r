package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): a bare id nested under a
// named object — the GraphQL / envelope shape
// {"data":{"user":{"id":42}}} and {"users":[{"id":42}]}
// — carried no collection hint, so the second path to
// the object was never inventoried.
func TestReview20261229NestedNamedObjectID(t *testing.T) {
	for name, resp := range map[string]string{
		"graphql": `{"data":{"user":{"id":42,"email":"a@lab.test"}}}`,
		"array":   `{"users":[{"id":42}]}`,
		"object":  `{"user":{"id":42}}`,
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200, "", `{"id":42}`),
			ex("alice", "GET", "https://lab.test/api/export", 200, "", resp),
		})
		if len(got) != 1 || len(got[0].Paths) != 1 {
			t.Errorf("%s: got %+v, want one family with the export path", name, got)
		}
	}
	// Positive controls: wrapper-only nesting and a
	// different object's nested id invent no family.
	for name, resp := range map[string]string{
		"wrapper":   `{"data":{"id":42}}`,
		"items":     `{"items":[{"id":42}]}`,
		"other obj": `{"document":{"id":42}}`,
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/users/42", 200, "", `{"id":42}`),
			ex("alice", "GET", "https://lab.test/api/export", 200, "", resp),
		})
		if len(got) != 0 {
			t.Errorf("%s: got %+v, want no family", name, got)
		}
	}
}
