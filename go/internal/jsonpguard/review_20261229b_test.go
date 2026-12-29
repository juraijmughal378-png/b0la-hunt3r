package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: dashboard/inbox/
// messages/documents routes carry the same authenticated
// data as profile/orders but were not in the sensitive
// vocabulary, so a JSONP callback there never co-fired
// the sensitive verdict. A widget route stays quiet and
// profile still co-fires (positive controls).
func TestReview20261229bSensitiveRouteVocabulary(t *testing.T) {
	for _, path := range []string{
		"/api/dashboard", "/api/inbox", "/api/messages",
		"/api/documents", "/api/myDocuments",
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/json", `{"ok":true}`)})
		e, ok := verdicts(entries)[VerdictCallbackSensitive]
		if !ok || !e.Loud {
			t.Errorf("path %s sensitive co-fire missing: %+v", path, entries)
		}
	}
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/widgets?callback=cb1",
		"application/json", `{"ok":true}`)})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("ordinary route loud: %+v", entries)
		}
	}
	entries = Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/profile?callback=cb1",
		"application/json", `{"ok":true}`)})
	if _, ok := verdicts(entries)[VerdictCallbackSensitive]; !ok {
		t.Fatalf("profile control lost: %+v", entries)
	}
}
