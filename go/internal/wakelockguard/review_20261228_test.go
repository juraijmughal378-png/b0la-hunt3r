package wakelockguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: origin canonicalisation folds only
// IDNA spellings of one host (punycode/unicode, ideographic
// dot, default port). A homoglyph host is a different
// origin and must not pool with the ASCII host it mimics.
func TestReview20261228OriginHostCanonical(t *testing.T) {
	body := `<script>navigator.wakeLock.request('screen')</script>`
	mk := func(url string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	// Cyrillic а in the second host: a distinct origin.
	got := Analyze([]models.Exchange{
		mk("https://app.example.test/x"),
		mk("https://аpp.example.test/x"),
	})
	if len(got) != 2 {
		t.Fatalf("homoglyph origin pooled: %+v", got)
	}
	same := [][2]string{
		{"https://xn--mnchen-3ya.example.test/x", "https://münchen.example.test/x"},
		{"https://app。example.test/x", "https://app.example.test/x"},
		{"https://app.example.test:443/x", "https://app.example.test/x"},
	}
	for _, pair := range same {
		got := Analyze([]models.Exchange{mk(pair[0]), mk(pair[1])})
		if len(got) != 1 || got[0].Hits != 2 {
			t.Fatalf("same origin split %q + %q: %+v", pair[0], pair[1], got)
		}
	}
	// Positive controls: known quiet stays quiet, known
	// loud stays loud.
	quiet := Analyze([]models.Exchange{mk("https://app.example.test/x")})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictRequest || quiet[0].Loud {
		t.Fatalf("quiet control: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{mk("http://app.example.test/x")})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud {
		t.Fatalf("loud control: %+v", loud)
	}
}
