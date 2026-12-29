package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: scrubEndpoint kept the authority
// prefix verbatim, so a hand-built entry whose endpoint
// carried userinfo printed the password in Detail even
// though the render scrub promises a credential riding
// in the endpoint cannot print. Analyze-produced
// entries never carried userinfo; the hand-built render
// path did.
func TestReview20261229HandBuiltEndpointUserinfoNotPrinted(t *testing.T) {
	secret := strings.Join([]string{"quiet", "value", "7319"}, "-")
	e := Entry{Method: "POST",
		Endpoint: "https://alice:" + secret + "@api.example.test/login",
		Verdict:  VerdictFewFailures, Identities: []string{"alice"},
		Failures: map[string]int{"alice": 1}, Hits: 1, Statuses: []int{401}}
	if strings.Contains(e.Detail(), secret) ||
		strings.Contains(e.Detail(), "alice:") {
		t.Fatalf("hand-built detail leaked userinfo: %s", e.Detail())
	}
	if !strings.Contains(e.Detail(), "https://api.example.test/login") {
		t.Fatalf("detail lost the endpoint: %s", e.Detail())
	}
	// Positive controls: a clean hand-built endpoint
	// renders unchanged, and an Analyze entry from a
	// userinfo recording still strips it.
	clean := e
	clean.Endpoint = "https://api.example.test/login"
	if !strings.Contains(clean.Detail(), "POST https://api.example.test/login") {
		t.Fatalf("clean endpoint changed: %s", clean.Detail())
	}
	got := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://alice:"+secret+"@api.example.test/login", 401),
	}))
	if strings.Contains(got.Endpoint, secret) ||
		strings.Contains(got.Detail(), secret) {
		t.Fatalf("analyze entry leaked userinfo: %+v %s", got, got.Detail())
	}
}
