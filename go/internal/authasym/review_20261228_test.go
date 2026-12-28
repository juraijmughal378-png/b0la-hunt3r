package authasym

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: an action-suffix write
// (POST /users/{id}/delete) acts on the same object as
// the guarded item read, but grouped as its own resource
// with no read baseline — the Dolibarr shape in
// action-route spelling was missed.
func TestReviewActionSuffixWrite(t *testing.T) {
	for _, action := range []string{"delete", "transfer", "approve"} {
		found := FindAsymmetries([]models.OperationSecurity{
			{Method: "GET", Path: "/api/users/{id}", State: "secured"},
			{Method: "POST", Path: "/api/users/{id}/" + action, State: "public"},
		})
		if len(found) != 1 || found[0].WriteMethod != "POST" {
			t.Errorf("action %s: found %+v, want one POST asymmetry", action, found)
		}
	}
	// Positive controls: an equally guarded action write is
	// no gap, and a sub-resource collection is still its own
	// resource, not the parent item.
	found := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/users/{id}", State: "secured"},
		{Method: "POST", Path: "/api/users/{id}/delete", State: "secured"},
		{Method: "POST", Path: "/api/users/{id}/posts", State: "public"},
	})
	if len(found) != 0 {
		t.Errorf("guarded action / sub-resource flagged: %+v", found)
	}
}
