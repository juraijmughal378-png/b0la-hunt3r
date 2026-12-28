package webmanifest

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: aggregation is origin-scoped and
// homoglyph hosts stay distinct origins (review_20261226
// header), but reviewOrigin folded every disguised
// spelling — a Cyrillic-а host pooled its hits and
// identities into the ASCII host's entry. IDNA spellings
// of one host (fullwidth, punycode, a leading-zero
// default port) must still pool.
func TestReview20261228HomoglyphOriginNotPooled(t *testing.T) {
	body := `<link rel="manifest" href="/m.json">`
	mk := func(label, url string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: url, ResponseBody: body}
	}
	got := Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/page"),
		mk("bob", "https://аpp.example.test/page"), // Cyrillic а
	})
	if len(got) != 2 {
		t.Fatalf("homoglyph origin pooled: %+v", got)
	}
	for _, e := range got {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("homoglyph entry pooled hits/identities: %+v", e)
		}
	}
	// Positive controls: genuine IDNA/default-port spellings
	// of one origin still aggregate into one entry.
	for name, pair := range map[string][2]string{
		"fullwidth":    {"https://app.example.test/page", "https://ａｐｐ.example.test/page"},
		"punycode":     {"https://bücher.example.test/page", "https://xn--bcher-kva.example.test/page"},
		"default port": {"https://app.example.test/page", "https://app.example.test:0443/page"},
	} {
		got := Analyze([]models.Exchange{
			mk("alice", pair[0]),
			mk("bob", pair[1]),
		})
		if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 2 {
			t.Errorf("%s spelling split one origin: %+v", name, got)
		}
	}
}
