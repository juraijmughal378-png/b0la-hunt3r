package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave33ex(url, id string) models.Exchange {
	return models.Exchange{Method: "POST", URL: url, Status: 200, IdentityLabel: id}
}

// Composed and decomposed spellings of one identity label
// render identically; counting them as two identities
// fabricates a cross-identity verdict from one person.
func TestWave33IdentityCompositionNoFabricatedCross(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave33ex("https://h.test/orders/1001/cancel", "caf\u00e9"),
		wave33ex("https://h.test/orders/1001/cancel", "cafe\u0301"),
		wave33ex("https://h.test/orders/1002/cancel", "ren\u00e9e"),
		wave33ex("https://h.test/orders/1002/cancel", "rene\u0301e"),
	})
	if len(entries) != 1 || entries[0].CrossObjects != 0 ||
		entries[0].Verdict != VerdictServed || len(entries[0].ServedBy) != 2 {
		t.Fatalf("composed/decomposed = %+v, want served, no cross, 2 identities", entries)
	}
	// A genuinely different accented identity still crosses.
	entries = Analyze([]models.Exchange{
		wave33ex("https://h.test/orders/1001/cancel", "caf\u00e9"),
		wave33ex("https://h.test/orders/1001/cancel", "cafe"),
	})
	if len(entries) != 1 || entries[0].CrossObjects != 1 {
		t.Fatalf("accented vs plain = %+v, want cross", entries)
	}
}

// Separator padding around a transition segment is
// spelling: --cancel-- groups and crosses with cancel.
func TestWave33SeparatorPaddedTransitionGroups(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave33ex("https://h.test/orders/1001/--cancel--", "alice"),
		wave33ex("https://h.test/orders/1001/cancel", "bob"),
		wave33ex("https://h.test/orders/1001/_cancel_", "carol"),
	})
	if len(entries) != 1 || entries[0].Template != "/orders/{id}/cancel" ||
		entries[0].CrossObjects != 1 || entries[0].Hits != 3 {
		t.Fatalf("padded transitions = %+v", entries)
	}
	// A leading-underscore resource name is not padding.
	entries = Analyze([]models.Exchange{
		wave33ex("https://h.test/_orders/1001/cancel", "alice"),
	})
	if len(entries) != 1 || entries[0].Template != "/_orders/{id}/cancel" {
		t.Fatalf("underscore resource = %+v", entries)
	}
}

// Detail: empty lists render "none" (never a blank that
// reads as a missing name) and hand-built duplicates do
// not forge a second transition or identity.
func TestWave33DetailEmptyAndDuplicateLists(t *testing.T) {
	detail := Entry{Template: "/x"}.Detail()
	if !strings.Contains(detail, "(none)") || !strings.Contains(detail, "served to none,") {
		t.Errorf("empty Detail = %q", detail)
	}
	detail = Entry{
		Template: "/x/cancel", Transitions: []string{"cancel", "cancel", ""},
		ServedBy: []string{"alice", "alice"}, Hits: 1, Served: 1,
	}.Detail()
	if strings.Count(detail, "cancel") != 2 || strings.Count(detail, "alice") != 1 {
		t.Errorf("duplicate Detail = %q", detail)
	}
}
