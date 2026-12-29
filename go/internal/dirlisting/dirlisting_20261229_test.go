package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A credential-shaped value recorded as the request method
// must not ride into Entry.Method verbatim: Detail already
// redacts it, but the entry field itself is what consumers
// render and group by, and sibling inventories redact the
// method at record time.
func TestLaneLSecretShapedMethodNeverRecorded(t *testing.T) {
	fake := "sk-" + "live" + strings.Repeat("FAKE", 4)
	exchange := page(apacheListing)
	exchange.Method = fake
	entries := Analyze([]models.Exchange{exchange})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("entries=%+v, want one served listing", entries)
	}
	if strings.Contains(entries[0].Method, "FAKE") ||
		strings.Contains(entries[0].Detail(), "FAKE") {
		t.Errorf("secret-shaped method leaked: method=%q detail=%q",
			entries[0].Method, entries[0].Detail())
	}
	// Positive control: an ordinary method is preserved and
	// the listing still flags.
	entries = Analyze([]models.Exchange{page(apacheListing)})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Verdict != VerdictServed {
		t.Errorf("control: entries=%+v, want GET served listing", entries)
	}
	// Benign control: a normal page stays quiet.
	normal := page(`<html><body><h1>Welcome</h1></body></html>`)
	if got := Analyze([]models.Exchange{normal}); len(got) != 0 {
		t.Errorf("normal page flagged: %+v", got)
	}
}
