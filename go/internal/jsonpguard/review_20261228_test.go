package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: jsonpCallback /
// jsonp_callback / callbackFunction are real JSONP
// parameter spellings servers honour.
func TestReview20261228CallbackSpellings(t *testing.T) {
	for _, param := range []string{
		"jsonpCallback", "jsonp_callback", "callbackFunction",
	} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?"+param+"=cb1",
				"application/javascript", `cb1({"ok":true})`),
		})
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("param %s not loud: %+v", param, entries)
		}
	}
	// Positive control: plain callback still loud, and
	// an unrelated param stays quiet.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/javascript", `cb1({"ok":true})`),
	})
	if len(entries) == 0 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?page=2",
			"application/javascript", `cb1({"ok":true})`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("unrelated param loud: %+v", entries)
		}
	}
}
