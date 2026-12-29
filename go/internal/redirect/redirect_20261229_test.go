package redirect

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: compound post-action redirect
// parameters (success_redirect, logout_redirect,
// continue_to, ...) carried external values past the
// inventory because only the bare names were listed.
func TestLaneKCompoundRedirectParams20261229(t *testing.T) {
	params := []string{
		"success_redirect", "error_redirect", "logout_redirect",
		"post_login_redirect", "continue_to", "redirect_path",
		"back_to", "forward_to", "target_path",
		"destination_path", "redirect_to_url", "after_login",
	}
	for _, p := range params {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/login?" + p + "=https://evil.example/phish",
			Status: 302,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictExternalObserved {
			t.Errorf("param %s: got %v, want one %s entry", p, es, VerdictExternalObserved)
		}
	}
	// Positive controls: a relative value under a compound
	// name is the safe shape, and an unrelated parameter
	// carrying an external URL is still not a redirect param.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/login?success_redirect=/dashboard",
		Status: 302,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictRelativeOnly {
		t.Errorf("relative compound: got %v, want %s", es, VerdictRelativeOnly)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/login?theme=https://evil.example/phish",
		Status: 302,
	}})
	if len(es) != 0 {
		t.Errorf("unrelated param: got %v, want none", es)
	}
}
