package oauth

// Lane M 2026-12-31: double-encoded flow parameters. A
// twice-decoding authorization server reads
// response_type=%2574oken as the implicit flow and
// %2563ode_challenge as PKCE; the inventory judged only
// the once-decoded spelling, hiding the implicit flow
// and fabricating a PKCE-missing signal.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneMDoubleEncodedImplicitFlowServed(t *testing.T) {
	for _, u := range []string{
		"https://auth.example.test/oauth/authorize?response_type=token&client_id=app",
		"https://auth.example.test/oauth/authorize?response_type=%2574oken&client_id=app",
		"https://auth.example.test/oauth/authorize?%2572esponse_type=token&client_id=app",
		"https://auth.example.test/oauth/authorize?response%255ftype=id%255ftoken&client_id=app",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", u, 302)}))
		if e.Verdict != VerdictImplicitFlowServed {
			t.Fatalf("%s verdict = %s, want implicit served", u, e.Verdict)
		}
	}
	// Refused implicit flow stays refused (outcome gate).
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=%2574oken", 400),
	}))
	if e.Verdict == VerdictImplicitFlowServed {
		t.Fatalf("refused double-encoded implicit verdict = %s", e.Verdict)
	}
}

func TestLaneMDoubleEncodedCodeChallengeCounts(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&%2563ode_challenge=abc123challenge&code_challenge_method=S256", 302),
	}))
	if e.Verdict == VerdictPKCEMissingServed || !e.CodeChallengePresent {
		t.Fatalf("double-encoded challenge entry = %+v", e)
	}
	// Control: genuinely missing challenge still signals.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&client_id=app", 302),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("missing challenge verdict = %s", e.Verdict)
	}
}

func TestLaneMDoubleEncodedRedirectParamName(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=abc123challenge&%2572edirect_uri=https://evil.example.test/cb", 302),
	}))
	if e.Verdict != VerdictExternalRedirectURIServed {
		t.Fatalf("double-encoded redirect_uri name verdict = %s cats=%v", e.Verdict, e.RedirectCategories)
	}
}

func TestLaneMDoubleEncodedAuthorizeSegment(t *testing.T) {
	for _, u := range []string{
		"https://auth.example.test/%2561uthorize?response_type=token",
		"https://auth.example.test/oauth2/%2561uthorize?response_type=token",
		"https://auth.example.test/%252foidc/authorize?response_type=token",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 302)})
		if len(entries) != 1 || entries[0].Verdict != VerdictImplicitFlowServed {
			t.Fatalf("%s entries = %+v, want implicit served", u, entries)
		}
	}
}

func TestLaneMCodeNoneHybridPKCEMissing(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code%20none&client_id=app", 302),
	}))
	if e.Verdict != VerdictPKCEMissingServed {
		t.Fatalf("code+none verdict = %s, want pkce missing", e.Verdict)
	}
}

func TestLaneMRedirectDecoyLoopbackExternal(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=code&code_challenge=x&redirect_uri=https%3A%2F%2Fevil.example%252f%40127.0.0.1%2Fcb", 302),
	}))
	if e.Verdict != VerdictExternalRedirectURIServed {
		t.Fatalf("decoy loopback verdict=%s cats=%v", e.Verdict, e.RedirectCategories)
	}
	// Detail wording matches the 3xx gate.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://auth.example.test/oauth/authorize?response_type=token", 302),
	}))
	if d := e.Detail(); !containsLaneM(d, "2xx/3xx") {
		t.Fatalf("detail wording = %s", d)
	}
}

func containsLaneM(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestLaneMDoubleEncodedJSONKeysAndMatrixWave2(t *testing.T) {
	post := func(body string) Entry {
		e := ex("alice", "POST", "https://auth.example.test/oauth/authorize", 302)
		e.RequestBody = body
		return only(t, Analyze([]models.Exchange{e}))
	}
	if e := post(`{"%2572esponse_type":"token"}`); e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("double-encoded JSON response_type verdict=%s", e.Verdict)
	}
	if e := post(`{"response_type":"code","%2563ode_challenge":"abc123challenge","code_challenge_method":"S256"}`); e.Verdict == VerdictPKCEMissingServed {
		t.Fatalf("double-encoded JSON code_challenge fabricated PKCE missing: %+v", e)
	}
	if e := post(`{"response_type":"code","code_challenge":"abc123challenge","%2572edirect_uri":"https://evil.example.test/cb"}`); e.Verdict != VerdictExternalRedirectURIServed {
		t.Fatalf("double-encoded JSON redirect_uri verdict=%s", e.Verdict)
	}
	e := only(t, Analyze([]models.Exchange{ex("alice", "GET",
		"https://auth.example.test/oauth/authorize;response_type=token", 302)}))
	if e.Verdict != VerdictImplicitFlowServed {
		t.Fatalf("matrix response_type verdict=%s", e.Verdict)
	}
	for _, id := range []string{"1234_5678_9012_3456_789", "1,234,567,890,123,456,789", "1234567890123456789.0"} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET",
			"https://auth.example.test/oauth/"+id+"/authorize?response_type=token", 302)}))
		if e.Endpoint != "https://auth.example.test/oauth/{id}/authorize" {
			t.Fatalf("grouped snowflake endpoint=%s", e.Endpoint)
		}
	}
}
