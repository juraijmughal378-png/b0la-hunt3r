package oauth

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Math-bold parameter name/value and identity twin judge
// as the plain spelling.
func TestReviewMathSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 200),
		ex("𝐚lice", "GET", "https://auth.example.test/oauth/authorize?𝐫𝐞𝐬𝐩𝐨𝐧𝐬𝐞_𝐭𝐲𝐩𝐞=𝐭𝐨𝐤𝐞𝐧", 200),
	})
	e := only(t, entries)
	if e.Verdict != VerdictImplicitFlowServed || e.Hits != 2 ||
		len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("math-bold flow evaded/split: %+v", entries)
	}
}

// Secret prefixes, comma-forged identities and duplicate
// hand-built lists must not leak/inflate Detail.
func TestReviewDetailLeaks(t *testing.T) {
	for _, label := range []string{"whsec_abc123def456", "npm_abc123def456", "hf_abc123def456", "glpat-abc123def456"} {
		entries := Analyze([]models.Exchange{
			ex(label, "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x", 200),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Detail(), label) ||
			strings.Contains(strings.Join(entries[0].Identities, ","), label) {
			t.Fatalf("secret label %q leaked: %+v", label, entries)
		}
	}
	d := Entry{Method: "GET", Endpoint: "https://auth.example.test/oauth/authorize",
		Verdict: VerdictOAuthServed, Identities: []string{"alice,bob", "alice,bob"},
		Scopes: []string{"read", "read"}}.Detail()
	if strings.Contains(d, "alice, bob") || strings.Count(d, "read") != 1 {
		t.Fatalf("hand-built Detail inflated: %s", d)
	}
}

// Homograph host is a different endpoint origin; punycode
// and inet_aton/loopback spellings of one host group.
func TestReviewHostGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x", 200),
		ex("alice", "GET", "https://аuth.example.test/oauth/authorize?response_type=code&code_challenge=x", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("homograph host pooled: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--bcher-kva.example.test/oauth/authorize?response_type=code&code_challenge=x", 200),
		ex("alice", "GET", "https://bücher.example.test/oauth/authorize?response_type=code&code_challenge=x", 200),
		ex("alice", "GET", "http://127.1/oauth/authorize?response_type=code&code_challenge=x", 200),
		ex("alice", "GET", "http://localhost/oauth/authorize?response_type=code&code_challenge=x", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("punycode/aton origin split: %+v", entries)
	}
}
