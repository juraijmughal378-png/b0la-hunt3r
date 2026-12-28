package ownership

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave AB (second pass): endpoint
// families were host-blind, so the same route+ID on two
// different origins pooled into one (family, ID) — a
// fabricated conflict, and identical content on the
// other origin marked the object shared, downgrading
// real evidence. Origin (scheme+host+port) must scope
// the map; the printed family stays path-only.
func TestReview20261228bCrossOriginNotPooled(t *testing.T) {
	body := `{"id":7,"title":"note","body":"private"}`
	m := NewOwnershipMap()
	m.Observe(models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.example/api/notes/7", Status: 200, ResponseBody: body})
	m.Observe(models.Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://b.example/api/notes/7", Status: 200, ResponseBody: body})
	if got := m.Conflicts(); len(got) != 0 {
		t.Errorf("cross-origin conflicts = %v, want none", got)
	}
	if m.IsShared("7") {
		t.Error("identical content on another origin marked object shared")
	}
	if got := m.OwnerOfAt("7", "GET https://a.example/api/notes/7"); got != "alice" {
		t.Errorf("OwnerOfAt(a) = %q, want alice", got)
	}
	if got := m.OwnerOfAt("7", "GET https://b.example/api/notes/7"); got != "bob" {
		t.Errorf("OwnerOfAt(b) = %q, want bob", got)
	}
	if got := m.OwnerOfAt("7", "GET http://a.example/api/notes/7"); got != "" {
		t.Errorf("OwnerOfAt(http a) = %q, want empty (different origin)", got)
	}
	// Positive control: same origin (case/default-port
	// spelling) still pools — conflict + shared as before.
	m2 := NewOwnershipMap()
	m2.Observe(models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.example/api/notes/7", Status: 200, ResponseBody: body})
	m2.Observe(models.Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://A.example.:443/api/notes/7", Status: 200, ResponseBody: body})
	if len(m2.Conflicts()) == 0 {
		t.Error("same-origin control: want a conflict")
	}
	if !m2.IsShared("7") {
		t.Error("same-origin control: want shared")
	}
	// Positive control: a relative registration still
	// resolves from an absolute lookup (no origin known).
	m3 := NewOwnershipMap()
	m3.Register(models.OwnedObject{ObjectID: "9", OwnerLabel: "alice",
		SourceEndpoint: "GET /api/notes/9"})
	if got := m3.OwnerOfAt("9", "GET https://a.example/api/notes/9"); got != "alice" {
		t.Errorf("relative-register OwnerOfAt = %q, want alice", got)
	}
}
