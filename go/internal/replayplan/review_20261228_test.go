package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave V: repeatedlyUnescape bounded
// at 4 passes reported ok even when the value was
// still changing, so a token parameter encoded more
// than 4 times rode into the drafted plan verbatim.
// Past the bound it must fail closed (pair dropped).
func TestReview20261228DeepEncodedTokenDropped(t *testing.T) {
	name := "%74oken" // "token", one encoding layer
	for i := 0; i < 6; i++ {
		name = strings.ReplaceAll(name, "%", "%25")
	}
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/notes/42?"+name+"=sekretvalue&view=full"),
	}, "alice")
	if len(checks) == 0 {
		t.Fatal("no checks drafted")
	}
	for _, c := range checks {
		if strings.Contains(c.ReadURL, "sekretvalue") {
			t.Errorf("deep-encoded token leaked into draft: %s", c.ReadURL)
		}
	}
	// Positive controls: ordinary query kept, plain
	// token still stripped.
	checks = Draft([]models.Exchange{
		owner("GET", "https://lab.example/notes/42?token=sekretvalue&view=full"),
	}, "alice")
	if len(checks) == 0 || !strings.Contains(checks[0].ReadURL, "view=full") ||
		strings.Contains(checks[0].ReadURL, "sekretvalue") {
		t.Errorf("positive control draft = %+v", checks)
	}
}
