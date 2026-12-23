package accessmatrix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Lane M review, 2026-12-23. Synthetic exchanges only.

// A private object learned from the owner's list must not be
// downgraded to shared by a shared nested owner.id sighting
// from that same list endpoint: the two sightings share a
// source endpoint, so endpoint equality cannot scope the
// downgrade — the family the marking was earned in must.
func TestLaneMSharedOwnerIDSameCollectionDoesNotDowngrade(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("alice", "GET", base+"/api/things", 200,
		`[{"id":42,"secret":"a-secret"}]`, ""))
	pub := `[{"id":99,"name":"public","owner":{"id":42,"name":"alice","city":"X"}}]`
	own.Observe(exchange("alice", "GET", base+"/api/things", 200, pub, ""))
	own.Observe(exchange("bob", "GET", base+"/api/things", 200, pub, ""))
	matrix := hardeningMatrix(t, own, []string{"alice", "bob"}, nil)
	if got := matrix.Expected("bob", "42", "GET "+base+"/api/things"); got != Denied {
		t.Errorf("bob/private list-learned thing 42 = %q, want denied (shared owner.id must not downgrade it)", got)
	}
	// The genuinely shared public element stays allowed.
	if got := matrix.Expected("bob", "99", "GET "+base+"/api/things"); got != Allowed {
		t.Errorf("bob/shared public thing 99 = %q, want allowed", got)
	}
}

// Periodic and sequential markers pass a distinct-character
// floor while carrying only a few effective characters;
// they must not be content proof on their own. A strong
// marker still is, and a bare 2xx stays inconclusive.
func TestLaneMPeriodicSequentialCanaryNotProof(t *testing.T) {
	for _, marker := range []string{
		"abcdabcdabcd", "abcd1234abcd1234", "abcdefgh", "12345678", "87654321",
	} {
		obj := models.OwnedObject{
			ObjectID: "42", OwnerLabel: "alice",
			SourceEndpoint: "GET " + base + "/api/things/42",
			CanaryMarker:   marker,
		}
		ex := exchange("bob", "GET", base+"/api/things/42", 200,
			`{"id":43,"note":"`+marker+`"}`, "")
		if ResponseContainsObject(obj, ex) {
			t.Errorf("low-entropy marker %q counted as content proof", marker)
		}
	}
	strong := models.OwnedObject{
		ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "GET " + base + "/api/things/42",
		CanaryMarker:   "b0la-canary-0123456789abcdef0123456789abcdef",
	}
	leak := exchange("bob", "GET", base+"/api/things/42", 200,
		`{"id":42,"note":"b0la-canary-0123456789abcdef0123456789abcdef"}`, "")
	if !ResponseContainsObject(strong, leak) {
		t.Error("strong canary marker no longer counts as content proof")
	}
}
