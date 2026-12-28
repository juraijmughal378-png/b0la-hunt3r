package displaymediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: the origin key did not fold
// punycode, so the unicode and xn-- spellings of one
// host split into two entries (hits/identities split
// across one origin). A homoglyph host is a different
// origin and must stay distinct.
func TestReview20261228cPunycodeOriginKey(t *testing.T) {
	body := "<script>" + w25Call + "</script>"
	mk := func(label, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	// Punycode/unicode/case/default-port spellings of one
	// host aggregate as one origin.
	entries := Analyze([]models.Exchange{
		mk("alice", "https://m\u00fcnchen.example.test/dashboard"),
		mk("bob", "https://xn--mnchen-3ya.example.test/dashboard"),
		mk("alice", "https://XN--MNCHEN-3YA.example.test.:443/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("punycode/unicode split one origin: %+v, want 1 entry, 3 hits, 2 identities", entries)
	}
	// Positive control: a second IDN label folds too, and
	// a different IDN host stays a separate origin.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://b\u00fccher.example.test/dashboard"),
		mk("alice", "https://xn--bcher-kva.example.test/dashboard"),
		mk("bob", "https://m\u00fcnchen.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("distinct IDN origins pooled: %+v, want 2 entries", entries)
	}
	// Homoglyph distinct: Cyrillic \u0430pp (xn--pp-6kc)
	// imitates Latin app but is a different origin in
	// both spellings; it must not fold onto app.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/dashboard"),
		mk("bob", "https://\u0430pp.example.test/dashboard"),
		mk("bob", "https://xn--pp-6kc.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("homoglyph origin folded onto Latin host: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Errorf("homoglyph identities pooled: %+v", e)
		}
	}
	// Malformed xn-- compares as spelled: it neither
	// crashes nor folds onto the unicode host.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://xn--!!!.example.test/dashboard"),
		mk("alice", "https://m\u00fcnchen.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("malformed punycode: %+v, want 2 entries", entries)
	}
}
