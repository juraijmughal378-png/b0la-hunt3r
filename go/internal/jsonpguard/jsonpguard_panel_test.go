package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-13 (Gemini): a callback answered
// as text/html executes as a page.
func TestCallbackHTMLContentType(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/api/feed?callback=renderFeed",
			ResponseBody: `renderFeed({"ok":true})`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
			}},
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictCallbackHTML && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("entries = %+v", entries)
	}
}

// Coverage review 2026-12-13: duplicate callback
// spellings must resolve deterministically (exact
// lower-case spelling wins), never by map order.
func TestCallbackSpellingDeterministic(t *testing.T) {
	for i := 0; i < 50; i++ {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL:          "https://app.example.test/api/feed?CALLBACK=fakeName&callback=realName",
				ResponseBody: `realName({"ok":true})`,
				ResponseHeaders: []models.HeaderRecord{
					{Name: "content-type", Present: true, Value: "application/json"},
				}},
		})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictCallbackReflected {
				found = true
			}
		}
		if !found {
			t.Fatalf("run %d: entries = %+v", i, entries)
		}
	}
}
