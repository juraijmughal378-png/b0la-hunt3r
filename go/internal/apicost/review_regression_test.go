package apicost

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: parseCount converted an out-of-range
// float (1e30) to int64, which wraps to a negative value
// on common platforms, so an enormous page-size request
// was silently missed. It must clamp, and NaN must be
// rejected rather than converted.
func TestHugeFloatPageSizeStillInventoried(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://api.example.test/items?limit=1e30",
	}})
	found := false
	for _, e := range entries {
		if e.Kind == KindPaginationLimit {
			found = true
			if e.MaxObserved < LargePageThreshold {
				t.Fatalf("MaxObserved = %d, want clamped huge value", e.MaxObserved)
			}
		}
	}
	if !found {
		t.Fatalf("huge float limit not inventoried: %+v", entries)
	}
	if _, ok := parseCount("NaN"); ok {
		t.Fatal("parseCount(NaN) accepted")
	}
}
