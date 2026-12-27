package mutation

// Review 2026-12-27: the swapped-in value can itself
// create the destructive carrier; finished mutations are
// reclassified, never labelled from the original alone.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestSwapCreatingDestructiveCarrierReclassified20261227(t *testing.T) {
	for _, ex := range []models.Exchange{
		{Method: "GET", URL: "https://lab.test/notes?action=42"},
		{Method: "GET", URL: "https://lab.test/notes/42"},
	} {
		ms := Mutate(ex, "42", "delete")
		found := false
		for _, m := range ms {
			if m.SafetyClass == SafetyDestructive && m.RequiresAllowWrites {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no destructive-labelled mutation in %+v", ex.URL, ms)
		}
	}
}
