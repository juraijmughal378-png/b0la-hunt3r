package enumeration

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Prefixed and compound-extension IDs (user-1.json,
// 1.tar.gz) walk the same objects their bare spellings
// do; pooling only the bare form hid the walk.
func TestReview20261229PrefixedExtensionWalk(t *testing.T) {
	var exchanges []models.Exchange
	for i := 1; i <= 6; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: fmt.Sprintf("https://lab.example/users/user-%d.json", i),
		})
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Verdict != VerdictWalk ||
		entries[0].DistinctIDs != 6 {
		t.Fatalf("prefixed-extension walk = %+v, want one walk of 6", entries)
	}
	// Positive controls: pagination and decimals still
	// invent no walk.
	var controls []models.Exchange
	for i := 1; i <= 6; i++ {
		controls = append(controls,
			models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: fmt.Sprintf("https://lab.example/users/page-%d.json", i)},
			models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: fmt.Sprintf("https://lab.example/prices/%d.5", i)},
		)
	}
	if got := Analyze(controls); len(got) != 0 {
		t.Fatalf("controls fabricated entries: %+v", got)
	}
}
