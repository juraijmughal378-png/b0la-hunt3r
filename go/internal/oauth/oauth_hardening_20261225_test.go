package oauth

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AG (2026-12-25): response-body echoes must not
// manufacture verdicts, secret segments in scopes, and
// hand-built Detail scrubbing.

func TestAG25ResponseBodyEchoMintsNoVerdict(t *testing.T) {
	// Implicit named only in the response body.
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "GET",
			"https://app.example.test/oauth/authorize?response_type=code&code_challenge=abc",
			200, "", `{"response_type":"token"}`),
	}))
	if e.Verdict == VerdictImplicitFlowServed {
		t.Fatalf("response echo minted implicit verdict: %+v", e)
	}
	// External redirect_uri named only in the response.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "GET",
			"https://app.example.test/oauth/authorize?response_type=code&code_challenge=abc&redirect_uri=http://127.0.0.1/cb",
			200, "", `{"redirect_uri":"https://evil.example.test/cb"}`),
	}))
	if e.Verdict == VerdictExternalRedirectURIServed ||
		len(e.RedirectCategories) != 1 || e.RedirectCategories[0] != RedirectLoopback {
		t.Fatalf("response echo minted external verdict: %+v", e)
	}
	// response_type=code only in the response: no PKCE verdict.
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "GET", "https://app.example.test/oauth/authorize",
			200, "", `{"response_type":"code"}`),
	}))
	if e.Verdict == VerdictPKCEMissingServed {
		t.Fatalf("response echo minted PKCE verdict: %+v", e)
	}
	// The same shapes on the request side still fire.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/oauth/authorize?response_type=token", 200),
	}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("request-side implicit lost: %+v", e)
	}
}

func TestAG25ScopeSecretSegmentNotRecorded(t *testing.T) {
	for _, scope := range []string{
		"https://app.example.test/auth/canarysecretvalue123",
		"read:canarysecretvalue123",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/oauth/authorize?response_type=code&code_challenge=x&scope="+scope, 200),
		}))
		if strings.Contains(strings.Join(e.Scopes, " "), "canarysecretvalue123") ||
			strings.Contains(e.Detail(), "canarysecretvalue123") {
			t.Fatalf("scope %q leaked secret segment: %+v", scope, e)
		}
	}
	// An ordinary URI scope still inventories.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/oauth/authorize?response_type=code&code_challenge=x&scope=https://app.example.test/auth/calendar.readonly", 200),
	}))
	if len(e.Scopes) != 1 {
		t.Fatalf("ordinary URI scope dropped: %+v", e)
	}
}

func TestAG25HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Method:     "GET\nFAKE",
		Endpoint:   "https://user:canarypass@app.example.test/oauth/authorize?token=canarysecretvalue123",
		Verdict:    VerdictOAuthServed,
		Identities: []string{"alice@example.test"},
		Scopes:     []string{"read\nFAKE"},
	}
	d := e.Detail()
	for _, bad := range []string{"\n", "FAKE", "canarypass", "canarysecretvalue123", "alice@example.test"} {
		if strings.Contains(d, bad) {
			t.Fatalf("hand-built detail leaked %q: %q", bad, d)
		}
	}
}
