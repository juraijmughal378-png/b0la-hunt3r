package authasym

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were strength's unknown-state
// default and resourceRoot's slash-less path.
func TestStrengthUnknownState(t *testing.T) {
	if got := strength("unknown-state"); got != 0 {
		t.Fatalf("unknown state = %d, want 0", got)
	}
	if strength("secured") != 3 || strength("global") != 3 || strength("undeclared") != 2 || strength("public") != 1 {
		t.Fatalf("ladder mismatch")
	}
	// An unknown write state never hides a weaker
	// write: it ranks below public.
	inv := []models.OperationSecurity{
		{Method: "GET", Path: "/api/docs", State: "secured"},
		{Method: "PUT", Path: "/api/docs", State: "mystery"},
	}
	found := FindAsymmetries(inv)
	if len(found) != 1 || found[0].WriteState != "mystery" {
		t.Fatalf("unknown write state = %+v, want one asymmetry", found)
	}
}

func TestResourceRootEdges(t *testing.T) {
	if got := resourceRoot("noslash"); got != "noslash" {
		t.Fatalf("slash-less = %q", got)
	}
	if got := resourceRoot("/api/users/{id}"); got != "/api/users" {
		t.Fatalf("trailing param = %q", got)
	}
	if got := resourceRoot("/api/users/{id}/posts/{post_id}"); got != "/api/users/{id}/posts" {
		t.Fatalf("double trailing param = %q", got)
	}
	if got := resourceRoot("/api/users"); got != "/api/users" {
		t.Fatalf("plain path = %q", got)
	}
}
