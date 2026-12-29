package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass, vocabulary: duration
// spellings that name their unit (expires_in_seconds,
// ttl_seconds, validity_seconds) and epoch spellings
// expires_on / expiry_date were unknown, so a signed URL
// carrying only those read as no-expiry or unjudgeable
// instead of proving its lifetime.
func TestReview29bExpiryVocabulary(t *testing.T) {
	sig := strings.Join([]string{"fake", "sig", "29"}, "-")
	one := func(rawURL string) Entry {
		t.Helper()
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL,
		}})
		if len(entries) != 1 {
			t.Fatalf("%s: %+v", rawURL, entries)
		}
		return entries[0]
	}
	for _, param := range []string{
		"expires_in_seconds", "ttl_seconds", "validity_seconds",
	} {
		e := one("https://cdn.example/o?signature=" + sig + "&" + param + "=2592000")
		if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
			t.Errorf("%s: %+v, want long-lived 2592000", param, e)
		}
	}
	for _, param := range []string{"expires_on", "expiry_date"} {
		e := one("https://cdn.example/o?signature=" + sig +
			"&iat=1767225600&" + param + "=1769817600")
		if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
			t.Errorf("%s: %+v, want long-lived 2592000", param, e)
		}
	}
	// Positive controls: known spellings unchanged, and a
	// signed URL with no expiry still reads no-expiry.
	if e := one("https://cdn.example/o?signature=" + sig + "&expires_in=3600"); e.MaxLifetimeSeconds != 3600 {
		t.Errorf("expires_in control: %+v", e)
	}
	if e := one("https://cdn.example/o?signature=" + sig); e.Verdict != VerdictNoExpiry {
		t.Errorf("no-expiry control: %+v", e)
	}
}
