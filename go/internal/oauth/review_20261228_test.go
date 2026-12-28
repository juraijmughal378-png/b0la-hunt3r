package oauth

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B: shortIDSegment
// folded any letter+digit segment of length >= 5 to
// {id}, so the canonical oauth2 and auth0 mount points
// pooled into one endpoint and one identity's implicit
// verdict was attributed to the other's flow.
func TestReview20261228OAuth2Auth0SegmentsNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth2/authorize?response_type=token", 200),
		ex("bob", "GET", "https://auth.example.test/auth0/authorize?response_type=code&code_challenge=abc", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 unpooled", entries)
	}
	var sawOAuth2, sawAuth0 bool
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "/oauth2/") {
			sawOAuth2 = true
			if e.Verdict != VerdictImplicitFlowServed {
				t.Errorf("oauth2 entry verdict = %s", e.Verdict)
			}
		}
		if strings.Contains(e.Endpoint, "/auth0/") {
			sawAuth0 = true
			if e.Verdict == VerdictImplicitFlowServed {
				t.Errorf("auth0 entry inherited implicit verdict: %+v", e)
			}
		}
	}
	if !sawOAuth2 || !sawAuth0 {
		t.Fatalf("literal segments lost: %+v", entries)
	}
}
