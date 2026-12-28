package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ (2026-12-28): header method tunnelling missed
// two spellings workflow already honours — the
// X-HTTP-Method header name, and a combined
// "GET, DELETE" override value whose safe first part
// hid the mutating verb behind it. A tunnelled DELETE
// on a race-prone route inventoried nothing.
func TestReview20261228HeaderOverrideSpellings(t *testing.T) {
	for _, hdr := range [][]models.HeaderRecord{
		{{Name: "X-HTTP-Method", Present: true, Value: "DELETE"}},
		{{Name: "X-HTTP-Method-Override", Present: true, Value: "GET, DELETE"}},
		{{Name: "X-Method-Override", Present: true, Value: "JUNK, PUT"}},
	} {
		entries := Analyze([]models.Exchange{
			exH("alice", "GET", "https://h.test/api/redeem", 200, "", hdr),
		})
		if len(entries) != 1 ||
			entries[0].Method != "DELETE" && entries[0].Method != "PUT" {
			t.Fatalf("tunnelled mutating verb missed: %+v -> %+v", hdr, entries)
		}
	}
	// Positive control: the plain override spelling
	// still applies.
	entries := Analyze([]models.Exchange{
		exH("alice", "GET", "https://h.test/api/redeem", 200, "",
			[]models.HeaderRecord{
				{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"},
			}),
	})
	if len(entries) != 1 || entries[0].Method != "DELETE" {
		t.Fatalf("plain header override must still apply: %+v", entries)
	}
	// Quiet lookalikes: safe/junk override values, alone
	// or combined, never invent a mutating verb.
	for _, hdr := range [][]models.HeaderRecord{
		{{Name: "X-HTTP-Method", Present: true, Value: "GET"}},
		{{Name: "X-HTTP-Method-Override", Present: true, Value: "GET, JUNK"}},
		{{Name: "X-HTTP-Method", Present: false, Value: "DELETE"}},
	} {
		entries := Analyze([]models.Exchange{
			exH("alice", "GET", "https://h.test/api/redeem", 200, "", hdr),
		})
		if len(entries) != 0 {
			t.Fatalf("safe/junk override must stay quiet: %+v -> %+v", hdr, entries)
		}
	}
}
