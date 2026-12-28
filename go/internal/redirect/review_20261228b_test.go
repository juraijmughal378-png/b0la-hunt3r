package redirect

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// OIDC post-logout, SAML RelayState and WS-Fed wreply
// carry the post-auth destination the same way next= does.
func TestReview28bFederatedRedirectParams(t *testing.T) {
	for _, param := range []string{"post_logout_redirect_uri", "RelayState", "wreply"} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example/logout?" + param + "=" + url.QueryEscape("//evil.example/"), Status: 302}})
		if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
			t.Fatalf("param %q: %+v", param, entries)
		}
	}
	// Positive control: an opaque state token is not a
	// redirect parameter.
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example/cb?state=" + url.QueryEscape("//evil.example/"), Status: 302}})
	if len(entries) != 0 {
		t.Fatalf("state invented: %+v", entries)
	}
}
