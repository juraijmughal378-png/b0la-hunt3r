package authasym

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): a parameter regex
// constraint containing a slash — Express :id([^/]+),
// Spring {id:[^/]+} — was split at that slash into two
// segments, so the write grouped as a different resource
// from the guarded collection read and was missed. The
// slash inside a constraint is pattern syntax, not a
// path separator.
func TestReviewRegexConstraintSlashGroups(t *testing.T) {
	for _, write := range []struct{ method, path string }{
		{"PUT", "/api/users/:id([^/]+)"},
		{"DELETE", "/api/docs/{id:[^/]+}"},
		{"PATCH", "/api/teams/:slug([a-z]+/[0-9]+)"},
		{"PUT", "/api/users/:id([^%2F]+)"},
	} {
		found := FindAsymmetries([]models.OperationSecurity{
			{Method: "GET", Path: "/api/users", State: "secured"},
			{Method: "GET", Path: "/api/docs", State: "secured"},
			{Method: "GET", Path: "/api/teams", State: "secured"},
			{Method: write.method, Path: write.path, State: "public"},
		})
		if len(found) != 1 || found[0].WriteMethod != write.method ||
			found[0].Kind != "write-public-while-read-secured" {
			t.Errorf("write %s %s: found %+v, want one public-write asymmetry",
				write.method, write.path, found)
		}
	}
	// Positive controls: an equally guarded constrained
	// write is no gap, and a sub-resource under a
	// constrained item is still its own resource — the
	// real separator after the constraint still separates.
	found := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/users", State: "secured"},
		{Method: "PUT", Path: "/api/users/:id([^/]+)", State: "secured"},
		{Method: "PUT", Path: "/api/users/:id([^/]+)/posts/{postId}", State: "public"},
		{Method: "DELETE", Path: "/api/users/extra/{id}", State: "public"},
	})
	if len(found) != 0 {
		t.Errorf("guarded / sub-resource writes flagged: %+v", found)
	}
}
