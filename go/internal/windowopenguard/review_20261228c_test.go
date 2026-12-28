package windowopenguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: the origin key (and same/cross
// classification) did not fold punycode, so unicode and
// xn-- spellings of one host split aggregation and a
// same-host window.open target read as cross-origin. A
// homoglyph host is a different origin, stays distinct.
func TestReview20261228cPunycodeOriginKey(t *testing.T) {
	body := `<script>window.open("https://partner.example.net/x")</script>`
	mk := func(label, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://m\u00fcnchen.example.test/dashboard"),
		mk("bob", "https://xn--mnchen-3ya.example.test/dashboard"),
		mk("alice", "https://XN--MNCHEN-3YA.example.test.:443/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 2 ||
		entries[0].Verdict != VerdictCrossOriginNoNoopener || !entries[0].Loud {
		t.Fatalf("punycode/unicode split one origin: %+v, want 1 loud entry, 3 hits, 2 identities", entries)
	}
	// Same host in the other spelling is same-origin,
	// not loud cross-origin (both directions).
	for _, tc := range []struct{ pageURL, target string }{
		{"https://m\u00fcnchen.example.test/dashboard",
			"https://xn--mnchen-3ya.example.test/x"},
		{"https://xn--mnchen-3ya.example.test/dashboard",
			"https://m\u00fcnchen.example.test/x"},
	} {
		entries = Analyze([]models.Exchange{page(tc.pageURL,
			`<script>window.open("`+tc.target+`")</script>`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
			entries[0].Loud {
			t.Errorf("page %q target %q: %+v, want quiet same-origin",
				tc.pageURL, tc.target, entries)
		}
	}
	// Positive control: a genuinely cross-origin IDN
	// target stays loud.
	entries = Analyze([]models.Exchange{page(
		"https://m\u00fcnchen.example.test/dashboard",
		`<script>window.open("https://xn--bcher-kva.example.test/x")</script>`)})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCrossOriginNoNoopener || !entries[0].Loud {
		t.Fatalf("cross-origin IDN control: %+v, want loud", entries)
	}
	// Homoglyph distinct: Cyrillic \u0430pp (xn--pp-6kc)
	// is not Latin app — separate aggregation origin,
	// and a target there is cross-origin loud.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/dashboard"),
		mk("bob", "https://\u0430pp.example.test/dashboard"),
		mk("bob", "https://xn--pp-6kc.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("homoglyph origin folded onto Latin host: %+v, want 2 entries", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<script>window.open("https://xn--pp-6kc.example.test/x")</script>`)})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCrossOriginNoNoopener || !entries[0].Loud {
		t.Fatalf("homoglyph target: %+v, want loud cross-origin", entries)
	}
}
