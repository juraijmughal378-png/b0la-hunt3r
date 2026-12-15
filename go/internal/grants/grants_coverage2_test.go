package grants

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were pathSegments' unparseable
// URL, bodyAction's malformed and non-object bodies,
// detectRevocation's DELETE and non-grant methods,
// and revokes' no-object DELETE, wrong-object DELETE,
// wrong-kind and no-matching-id explicit revocations.
func TestPathSegmentsUnparseable(t *testing.T) {
	if got := pathSegments("://bad url"); got != nil {
		t.Fatalf("unparseable = %v, want nil", got)
	}
}

func TestBodyActionEdges(t *testing.T) {
	if got := bodyAction("{bad"); got != "" {
		t.Fatalf("malformed = %q", got)
	}
	if got := bodyAction(`[1, 2]`); got != "" {
		t.Fatalf("non-object = %q", got)
	}
	if got := bodyAction(`{"action": 42}`); got != "" {
		t.Fatalf("non-string action = %q", got)
	}
	if got := bodyAction(`{"type": "Unsubscribe"}`); got != "unsubscribe" {
		t.Fatalf("type field = %q, want unsubscribe", got)
	}
}

func TestDetectRevocationMethods(t *testing.T) {
	kind, explicit := detectRevocation(models.Exchange{Method: "DELETE", URL: "https://api.example.test/api/docs/1/follow"})
	if kind != "" || !explicit {
		t.Fatalf("DELETE = (%q, %v), want (\"\", true)", kind, explicit)
	}
	kind, explicit = detectRevocation(models.Exchange{Method: "GET", URL: "https://api.example.test/api/docs/1/unfollow"})
	if kind != "" || explicit {
		t.Fatalf("GET = (%q, %v), want (\"\", false)", kind, explicit)
	}
	kind, explicit = detectRevocation(models.Exchange{Method: "POST", URL: "https://api.example.test/api/docs/1/unfollow"})
	if kind != "follow" || !explicit {
		t.Fatalf("POST unfollow = (%q, %v), want (follow, true)", kind, explicit)
	}
}

func TestRevokesEdges(t *testing.T) {
	grant := &Grant{Kind: "follow", ObjectID: "42", Family: "/api/docs/{id}/follow"}
	// DELETE on the grant route with no object named
	// revokes it.
	del := models.Exchange{Method: "DELETE", Status: 200, URL: "https://api.example.test/api/docs/follow"}
	// The route must match the family: use the grant's
	// own template.
	del.URL = "https://api.example.test/api/docs/42/follow"
	if !revokes(del, grant, nil) {
		t.Fatalf("DELETE on grant route with no ids must revoke")
	}
	// DELETE on the grant route for a different object
	// does not revoke this grant.
	if revokes(del, grant, []string{"99"}) {
		t.Fatalf("DELETE for another object must not revoke")
	}
	// DELETE on the grant route for the same object
	// revokes it.
	if !revokes(del, grant, []string{"42"}) {
		t.Fatalf("DELETE for the same object must revoke")
	}
	// Explicit un- action with the wrong kind.
	unfollow := models.Exchange{Method: "POST", Status: 200, URL: "https://api.example.test/api/docs/42/unshare", RequestBody: ""}
	if revokes(unfollow, grant, []string{"42"}) {
		t.Fatalf("unshare must not revoke a follow grant")
	}
	// Explicit un- action with the right kind but no
	// matching object.
	unf := models.Exchange{Method: "POST", Status: 200, URL: "https://api.example.test/api/docs/42/unfollow", RequestBody: ""}
	if revokes(unf, grant, []string{"99"}) {
		t.Fatalf("unfollow for another object must not revoke")
	}
	if !revokes(unf, grant, []string{"42"}) {
		t.Fatalf("unfollow for the same object must revoke")
	}
}
