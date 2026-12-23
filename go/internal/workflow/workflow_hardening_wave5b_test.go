package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5B (signed-ID review): a plus-signed numeric ID
// (+1001) is the same identifier shape shadow's numeric rule
// already folds. It must not print verbatim in the template
// (value leak) and must group/cross with the plain spelling
// of the same object, while a negative ID stays a distinct
// object from its positive twin.
func TestWave5BPlusSignedIDFoldsAndCrosses(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/+1001/cancel", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one merged route", entries)
	}
	e := entries[0]
	if e.Template != "/orders/{id}/cancel" || strings.Contains(e.Template, "1001") {
		t.Fatalf("template = %q, want folded {id} with no value", e.Template)
	}
	if e.Verdict != VerdictCrossServed || e.CrossObjects != 1 || e.DistinctObjects != 1 {
		t.Fatalf("entry = %+v, want one crossed object", e)
	}

	// Extension-glued and part-glued spellings fold the same way.
	for _, rawURL := range []string{
		"http://lab/orders/+1001.json/cancel",
		"http://lab/orders/order-+1001/cancel",
	} {
		got := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)})
		if len(got) != 1 || strings.Contains(got[0].Template, "1001") ||
			got[0].DistinctObjects != 1 {
			t.Errorf("%s: entries = %+v, want folded single object", rawURL, got)
		}
	}

	// -1001 is a different object from 1001: no fabricated cross.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/-1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].CrossObjects != 0 ||
		entries[0].DistinctObjects != 2 {
		t.Fatalf("negative-twin entries = %+v, want two distinct objects", entries)
	}
}
