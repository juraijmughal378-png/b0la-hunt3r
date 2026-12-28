package fontguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: aggregation pooled origins, a secret-shaped identity label printed verbatim, and a hand-built Entry leaked through Detail. The origin key also folds
// punycode, so the unicode and xn-- spellings of one
// host aggregate as one origin while a homoglyph host
// stays distinct.
func TestReview20261228cOriginSecretDetail(t *testing.T) {
	body := `<style>@font-face{font-family:X;src:url(/f.woff2);font-display:swap}</style>`
	mk := func(label, rawURL, b string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: b}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://a.example.test/dashboard", body),
		mk("bob", "https://b.example.test/dashboard", body),
	})
	if len(entries) != 2 {
		t.Fatalf("origin pooling: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("pooled entry: %+v, want 1 hit / 1 identity", e)
		}
	}
	// Positive control: same-origin spellings (case,
	// trailing dot, default port, punycode/unicode) still
	// aggregate, and an empty label lists no identity.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://APP.example.test.:443/dashboard", body),
		mk("", "https://app.example.test/dashboard", body),
		mk("  ", "https://app.example.test/dashboard", body),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("same-origin control: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		mk("alice", "https://m\u00fcnchen.example.test/dashboard", body),
		mk("bob", "https://xn--mnchen-3ya.example.test/dashboard", body),
		mk("alice", "https://XN--MNCHEN-3YA.example.test.:443/dashboard", body),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("punycode/unicode split one origin: %+v, want 1 entry, 3 hits, 2 identities", entries)
	}
	// Homoglyph distinct: Cyrillic \u0430pp (xn--pp-6kc)
	// is a different origin from Latin app in both
	// spellings; malformed xn-- compares as spelled.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/dashboard", body),
		mk("bob", "https://\u0430pp.example.test/dashboard", body),
		mk("bob", "https://xn--pp-6kc.example.test/dashboard", body),
		mk("alice", "https://xn--!!!.example.test/dashboard", body),
	})
	if len(entries) != 3 {
		t.Fatalf("homoglyph/malformed origin folded: %+v, want 3 entries", entries)
	}
	// Secret/comma/email labels never print; distinct
	// secret labels stay distinct identities.
	const secret = "sk_live_supersecretvalue123"
	entries = Analyze([]models.Exchange{
		mk(secret, "https://app.example.test/dashboard", body),
		mk("whsec_anothersecretvalue456", "https://app.example.test/dashboard", body),
		mk("alice,bob", "https://app.example.test/dashboard", body),
		mk("alice@example.test", "https://app.example.test/dashboard", body),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 4 {
		t.Fatalf("secret labels: %+v, want 1 entry / 4 redacted identities", entries)
	}
	joined := strings.Join(entries[0].Identities, " ") + entries[0].Detail()
	for _, leak := range []string{secret, "whsec_anothersecretvalue456",
		"alice,bob", "alice@example.test"} {
		if strings.Contains(joined, leak) {
			t.Errorf("secret label leaked %q: %s", leak, joined)
		}
	}
	// Hand-built Detail is a printing boundary.
	hand := Entry{Template: "/x/" + secret + "/alice@example.test",
		Method: "GET\n" + secret, Verdict: VerdictSameOriginFont, Hits: -3,
		Identities: []string{secret, "alice", "alice", ""},
		Statuses:   []int{200, 200, 999, -1},
		Shapes:     []string{"src:relative:same-origin:no-format:display-swap\n" + secret, "src:relative:same-origin:no-format:display-swap"}}
	d := hand.Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "alice@example.test") ||
		strings.Contains(d, "\n") || strings.Contains(d, "-3") ||
		strings.Contains(d, "999") || !strings.Contains(d, "alice") {
		t.Errorf("hand-built Detail leaked/overclaimed: %q", d)
	}
	// Positive control: the plain shape still inventories.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/dashboard", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginFont || entries[0].Hits != 1 {
		t.Fatalf("positive control: %+v", entries)
	}
}
