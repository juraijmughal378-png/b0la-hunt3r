package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass (wave AE): non-numeric
// parent identity pooling distinct subtrees. The first
// pass keyed the parent tuple on numeric IDs only, so a
// UUID/ObjectID parent — folded to {id} in the family —
// contributed nothing to aggregation and two tenants'
// halves pooled into one fabricated walk.

func r28bWalk(label, format string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(label, fmt.Sprintf(format, id), 200))
	}
	return out
}

func TestReview20261228bUUIDParentsDoNotPoolSubtrees(t *testing.T) {
	const orgA = "9f2c1a4b-1111-4222-8333-444455556666"
	const orgB = "1a2b3c4d-5555-4666-8777-88889999aaaa"
	exchanges := r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgA+"/users/%d", 1, 2, 3)
	exchanges = append(exchanges, r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgB+"/users/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct UUID parents pooled into one walk: %+v", got)
	}
	// Query-carried IDs under distinct UUID parents likewise.
	exchanges = r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgA+"/users?id=%d", 1, 2, 3)
	exchanges = append(exchanges, r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgB+"/users?id=%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct UUID parents pooled query walk: %+v", got)
	}
	// A 24-hex ObjectID parent is identity too.
	exchanges = r28bWalk("alice",
		"https://lab.example.test/orgs/507f1f77bcf86cd799439011/users/%d", 1, 2, 3)
	exchanges = append(exchanges, r28bWalk("alice",
		"https://lab.example.test/orgs/507f1f77bcf86cd799439012/users/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct ObjectID parents pooled into one walk: %+v", got)
	}
	// Positive control: one UUID parent walked in full is
	// still a walk, and the parent value never prints.
	got := Analyze(r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgA+"/users/%d", 1, 2, 3, 4, 5, 6))
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		got[0].Family != "/orgs/{id}/users/{id}" ||
		strings.Contains(got[0].Detail(), orgA) {
		t.Fatalf("single UUID-parent walk = %+v", got)
	}
	// Positive control: case spelling of the same UUID
	// parent is one subtree.
	exchanges = r28bWalk("alice",
		"https://lab.example.test/orgs/"+orgA+"/users/%d", 1, 2, 3)
	exchanges = append(exchanges, r28bWalk("alice",
		"https://lab.example.test/orgs/"+strings.ToUpper(orgA)+"/users/%d", 4, 5, 6)...)
	got = Analyze(exchanges)
	if len(got) != 1 || got[0].DistinctIDs != 6 || got[0].Verdict != VerdictWalk {
		t.Fatalf("UUID parent case split one subtree: %+v", got)
	}
}

func TestReview20261228bNamedValueParentsDoNotPool(t *testing.T) {
	// tenant=acme and tenant=globex name different
	// subtrees; the family folds the value away, so the
	// parent tuple must carry it or the halves pool.
	exchanges := r28bWalk("alice",
		"https://lab.example.test/orgs/tenant=acme/users/%d", 1, 2, 3)
	exchanges = append(exchanges, r28bWalk("alice",
		"https://lab.example.test/orgs/tenant=globex/users/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct tenant= parents pooled into one walk: %+v", got)
	}
	// Positive control: one tenant walked in full.
	got := Analyze(r28bWalk("alice",
		"https://lab.example.test/orgs/tenant=acme/users/%d", 1, 2, 3, 4, 5, 6))
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Fatalf("single tenant= walk = %+v", got)
	}
	if strings.Contains(got[0].Family, "acme") {
		t.Fatalf("tenant value printed in family: %q", got[0].Family)
	}
}
