package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: camelCase route segments carry the
// same sensitive words as hyphen/underscore spellings
// (userProfile is the profile route). Lower-casing the
// whole segment before matching missed every one, so the
// sensitive co-fire never fired on such routes.
func TestReview20261229CamelCaseSensitiveRoutes(t *testing.T) {
	for _, path := range []string{
		"/api/userProfile", "/api/accountDetails",
		"/api/orderHistory", "/api/adminPanel",
		"/api/profileSettings", "/api/myOrders",
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/json", `{"ok":true}`)})
		e, ok := verdicts(entries)[VerdictCallbackSensitive]
		if !ok || !e.Loud {
			t.Errorf("path %s sensitive co-fire missing: %+v", path, entries)
		}
	}
	// Positive controls: a plain sensitive segment still
	// co-fires, and an ordinary camelCase route stays
	// quiet inventory only.
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/users?callback=cb1",
		"application/json", `{"ok":true}`)})
	if _, ok := verdicts(entries)[VerdictCallbackSensitive]; !ok {
		t.Fatalf("plain sensitive route lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/widgetList?callback=cb1",
		"application/json", `{"ok":true}`)})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("ordinary camelCase route loud: %+v", entries)
		}
	}
}
