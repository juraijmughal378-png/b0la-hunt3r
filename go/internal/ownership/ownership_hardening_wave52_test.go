package ownership

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 52: identity padding must not fabricate conflicts
// or shared marking; camelCase ID fields; exact big-number
// core comparison; ID spelling folding; empty claims.

func TestWave52PaddedIdentityIsSameOwner(t *testing.T) {
	m := NewOwnershipMap()
	body := `{"id":7,"name":"note","body":"private"}`
	m.Observe(exchange("alice", "GET", "https://api.test/notes/7", "", body, 200))
	m.Observe(exchange(" alice\nFAKE", " get ", "https://api.test/notes/7", "", body, 200))
	if got := m.Conflicts(); len(got) != 0 {
		t.Fatalf("padded label fabricated conflict: %v", got)
	}
	if m.IsShared("7") {
		t.Fatal("same identity under padded label marked object shared")
	}
	if got := m.ObjectsOwnedBy(" alice "); len(got) == 0 {
		t.Fatal("ObjectsOwnedBy padded label found nothing")
	}
	if got := m.OwnerOf("7"); got != "alice" {
		t.Fatalf("OwnerOf = %q", got)
	}
}

func TestWave52CamelCaseIDFields(t *testing.T) {
	refs := ExtractObjectRefs(exchange("alice", "GET", "https://api.test/me", "",
		`{"ownerId":7,"userID":8,"valid":"x","grid":9,"covid":10,"documentId":"doc-1"}`, 200))
	ids := map[string]bool{}
	for _, r := range refs {
		ids[r.ObjectID] = true
	}
	for _, want := range []string{"7", "8", "doc-1"} {
		if !ids[want] {
			t.Fatalf("camelCase ID %s not extracted: %+v", want, refs)
		}
	}
	for _, bad := range []string{"9", "10"} {
		if ids[bad] {
			t.Fatalf("lookalike field extracted ID %s: %+v", bad, refs)
		}
	}
}

func TestWave52BigNumberCoreNotShared(t *testing.T) {
	m := NewOwnershipMap()
	m.Observe(exchange("alice", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"n":12345678901234567890,"name":"x"}]}`, 200))
	m.Observe(exchange("bob", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"n":12345678901234567891,"name":"x"}]}`, 200))
	if m.IsShared("1") {
		t.Fatal("distinct big integers compared equal via float64; private object marked shared")
	}
	// Numerically equal spellings still match.
	m2 := NewOwnershipMap()
	m2.Observe(exchange("alice", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"n":7,"name":"x"}]}`, 200))
	m2.Observe(exchange("bob", "GET", "https://api.test/items", "",
		`{"items":[{"id":1,"n":7.0,"name":"x"}]}`, 200))
	if !m2.IsShared("1") {
		t.Fatal("7 vs 7.0 core no longer shared")
	}
}

func TestWave52IDSpellingFolding(t *testing.T) {
	m := NewOwnershipMap()
	upper := "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
	lower := strings.ToLower(upper)
	m.Observe(exchange("alice", "GET", "https://api.test/notes/"+upper, "", `{"body":"a"}`, 200))
	m.Observe(exchange("bob", "GET", "https://api.test/notes/"+lower, "", `{"body":"b"}`, 200))
	if got := m.Conflicts(); len(got) != 1 {
		t.Fatalf("UUID case variants not one object: conflicts=%v objects=%+v", got, m.AllObjects())
	}
	if got := m.OwnerOf(lower); got != "alice" {
		t.Fatalf("OwnerOf(lower) = %q", got)
	}
	m2 := NewOwnershipMap()
	m2.Observe(exchange("alice", "GET", "https://api.test/notes/007", "", `{"body":"a"}`, 200))
	m2.Observe(exchange("bob", "GET", "https://api.test/notes/7", "", `{"body":"b"}`, 200))
	if got := m2.Conflicts(); len(got) != 1 {
		t.Fatalf("007 vs 7 not one object: conflicts=%v objects=%+v", got, m2.AllObjects())
	}
}

func TestWave52EmptyClaimsIgnored(t *testing.T) {
	m := NewOwnershipMap()
	m.Observe(exchange("  ", "GET", "https://api.test/notes/7", "", `{"id":7}`, 200))
	m.Register(models.OwnedObject{ObjectID: "", OwnerLabel: "alice", SourceEndpoint: "GET https://api.test/notes/"})
	m.Register(models.OwnedObject{ObjectID: "9", OwnerLabel: " ", SourceEndpoint: "GET https://api.test/notes/9"})
	if got := m.AllObjects(); len(got) != 0 {
		t.Fatalf("empty claims stored: %+v", got)
	}
	// A real claim after the empties still learns cleanly.
	m.Observe(exchange("alice", "GET", "https://api.test/notes/7", "", `{"id":7}`, 200))
	if got := m.OwnerOf("7"); got != "alice" || len(m.Conflicts()) != 0 {
		t.Fatalf("owner=%q conflicts=%v", got, m.Conflicts())
	}
}
